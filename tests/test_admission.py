from __future__ import annotations

import hashlib
import io
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version as distribution_version
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from dinkster_registry import RegistryError
from dinkster_registry.archive_admission import (
    AdmissionFinding,
    StageResult,
    run_doctor_static,
    run_executable_probe,
)
from dinkster_workers.sandbox import ProbeJail
from fastapi.testclient import TestClient
from runtime_fixture import RuntimeFixture
from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError

import dinkster_registry_service.admission as admission_module
import dinkster_registry_service.scan_engine as engine_module
import dinkster_registry_service.scan_execution as execution_module
from dinkster_registry_service.accounts import PublisherIdentity
from dinkster_registry_service.admission import (
    AdmissionError,
    AdmissionService,
    LeaseLost,
    quarantine_object_key,
)
from dinkster_registry_service.admission_checks import run_manifest_admission
from dinkster_registry_service.app import create_app
from dinkster_registry_service.artifacts import build_registry_fixture_archive
from dinkster_registry_service.database import (
    AuditEventRecord,
    Database,
    NamespaceGrantRecord,
    OutboxRecord,
    PackRecord,
    ReleaseCandidateRecord,
    ReleaseDependencyRecord,
    ReleaseRecord,
    ReleaseScanRunRecord,
)
from dinkster_registry_service.digests import artifact_digest
from dinkster_registry_service.indexes import StaticIndexes, queue_index_rebuild
from dinkster_registry_service.object_store import (
    MAX_ARTIFACT_SIZE,
    LocalFilesystemObjectStore,
    ObjectStoreError,
)
from dinkster_registry_service.ownership import transfer_ownership
from dinkster_registry_service.principals import PrincipalRepository
from dinkster_registry_service.scan_engine import ScanEngineError
from dinkster_registry_service.security import SecurityRelease
from dinkster_registry_service.security_repository import (
    NoticeChange,
    SecurityRepository,
    UploadChange,
)
from dinkster_registry_service.seed import FIXTURE_ROOT, seed_fixtures
from dinkster_registry_service.settings import ServerSettings
from dinkster_registry_service.wheels import (
    extracted_wheel,
    inspect_wheel,
    run_wheel_integrity,
    run_wheel_security,
)


def _fixture_source(tmp_path: Path, name: str = "example-pack") -> Path:
    source = tmp_path / name
    shutil.copytree(FIXTURE_ROOT / "example-pack", source)
    manifest_path = source / "dinkster-pack.toml"
    manifest = manifest_path.read_text()
    manifest = manifest.replace('publisher = "dinkster"\n', "")
    manifest = manifest.replace('name = "example-pack"', f'name = "{name}"')
    manifest = manifest.replace('namespaces = ["example"]', f'namespaces = ["{name}"]')
    manifest_path.write_text(manifest)
    nodes_path = source / "nodes.py"
    nodes_path.write_text(nodes_path.read_text().replace("example.", f"{name}."))
    return source


def _archive(tmp_path: Path, name: str = "example-pack", version: str = "1.2.3") -> bytes:
    source = _fixture_source(tmp_path, name)
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(
        manifest.read_text().replace("[pack]\n", f'[pack]\nversion = "{version}"\nengine = ">=0"\n')
    )
    return build_registry_fixture_archive(source)


def _service(
    database: Database,
    tmp_path: Path,
    *,
    worker_id: str = "test-worker",
    lease_seconds: int = 60,
    max_attempts: int = 3,
) -> AdmissionService:
    return AdmissionService(
        database,
        LocalFilesystemObjectStore(tmp_path / "objects"),
        settings=ServerSettings(scanner_max_attempts=max_attempts),
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        require_isolation=False,
    )


def _client(database_url: str, object_root: Path) -> TestClient:
    return TestClient(
        create_app(
            ServerSettings(
                database_url=database_url,
                object_store_root=object_root,
                public_base_url="http://testserver",
                cursor_secret=b"admission-test-cursor-secret",
            )
        ),
        raise_server_exceptions=False,
    )


def _assert_rejected(service: AdmissionService, candidate_id: UUID, code: str) -> None:
    assert service.run_once()
    status = service.status(candidate_id)
    assert status.status == "rejected"
    assert any(finding.code == code and finding.effect == "block" for finding in status.findings)
    with service.database.session() as session:
        candidate = session.get(ReleaseCandidateRecord, candidate_id)
        assert candidate is not None and candidate.release_id is None


def test_mandatory_stage_functions_accept_the_registry_fixture(
    database: Database, tmp_path: Path
) -> None:
    archive = _archive(tmp_path)
    assert not run_wheel_integrity(
        archive, len(archive), artifact_digest(archive), "example-pack", "1.2.3"
    ).blocked
    with extracted_wheel(archive, inspect_wheel(archive, "example-pack", "1.2.3")) as root:
        with database.session() as session:
            manifest = run_manifest_admission(root, "example-pack", "1.2.3", session)
        doctor = run_doctor_static(root)
        probe = run_executable_probe(root, require_isolation=False)
    security = run_wheel_security(archive)
    assert not manifest.blocked
    assert not doctor.blocked
    assert not probe.blocked
    assert probe.data is not None and len(probe.data["schemas"]) == 2
    assert not security.blocked


def test_engine_binding_survives_claim_and_cannot_change_on_replay(
    database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    archive = _archive(tmp_path)
    binding = {"commit": "a" * 40, "manifestDigest": "sha256:" + "b" * 64}
    engine = json.dumps(binding).encode()
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3", engine=engine)
    assert (
        service.submit(archive, pack_name="example-pack", version="1.2.3", engine=engine)
        == candidate_id
    )
    claim = service.claim()
    assert claim is not None and claim.id == candidate_id and claim.scan_engine == binding
    for changed in (
        None,
        {**binding, "commit": "c" * 40},
        {**binding, "manifestDigest": "sha256:" + "d" * 64},
    ):
        with pytest.raises(AdmissionError, match="different archive, lock or engine bindings"):
            service.submit(
                archive,
                pack_name="example-pack",
                version="1.2.3",
                engine=json.dumps(changed).encode() if changed is not None else None,
            )
    with database.session() as session, pytest.raises(SQLAlchemyError, match="immutable"):
        with session.begin():
            session.execute(update(ReleaseCandidateRecord).values(scan_engine=None))


@pytest.mark.parametrize(
    "engine",
    (
        b"",
        b"x" * 1025,
        b"[]",
        b"{}",
        b'{"commit":"a","commit":"b","manifestDigest":"sha256:abc"}',
        json.dumps({"commit": "a" * 39, "manifestDigest": "sha256:" + "b" * 64}).encode(),
        json.dumps({"commit": "a" * 40, "manifestDigest": "sha256:" + "B" * 64}).encode(),
        json.dumps({"commit": "a" * 40, "manifestDigest": "sha256:" + "b" * 63}).encode(),
        json.dumps(
            {"commit": "a" * 40, "manifestDigest": "sha256:" + "b" * 64, "url": "x"}
        ).encode(),
    ),
)
def test_submission_rejects_malformed_engine_binding(tmp_path: Path, engine: bytes) -> None:
    database = Database(f"sqlite:///{tmp_path / 'registry.db'}")
    try:
        service = _service(database, tmp_path)
        with pytest.raises(ScanEngineError):
            service.submit(b"archive", pack_name="example-pack", version="1.2.3", engine=engine)
    finally:
        database.dispose()


@pytest.mark.parametrize(
    ("declared", "entry"),
    ((False, "empty"), (True, "empty"), (True, "broken"), (True, "invalid-schema")),
)
def test_catalog_declaration_accepts_only_a_valid_empty_catalog(
    database: Database, database_url: str, tmp_path: Path, declared: bool, entry: str
) -> None:
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    if declared:
        manifest.write_text(
            manifest.read_text().replace(
                "[pack]\n", '[pack]\nnode-source = "remote-gateway-catalog"\n'
            )
        )
    nodes = source / "nodes.py"
    if entry == "empty":
        nodes.write_text("PACK_NODES = []\n")
    elif entry == "broken":
        nodes.write_text('raise RuntimeError("broken entry")\n')
    else:
        nodes.write_text(
            nodes.read_text().replace('node_type="example-pack.resize"', 'node_type=""')
        )
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate_id)
    accepted = declared and entry == "empty"
    assert status.status == ("accepted" if accepted else "rejected")
    with _client(database_url, tmp_path / "objects") as client:
        response = client.get("/v1/packs/example-pack/versions/1.2.3")
        assert response.status_code == (200 if accepted else 404)
        if accepted:
            assert response.json()["manifest"]["nodeSource"] == "remote-gateway-catalog"
            assert response.json()["nodes"] == []
        else:
            assert any(finding.effect == "block" for finding in status.findings)
            if not declared:
                assert any(finding.code == "probe.no-schemas" for finding in status.findings)


def test_isolated_probe_refuses_to_degrade_on_macos(tmp_path: Path) -> None:
    if sys.platform == "linux":
        pytest.skip("the container smoke test covers Linux isolation")
    source = _fixture_source(tmp_path)
    result = run_executable_probe(source, require_isolation=True)
    assert result.blocked
    assert result.findings[0].code == "probe.isolation-unavailable"


def test_probe_refuses_degraded_bubblewrap_jail(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "dinkster_registry.archive_admission.detect_probe_jail",
        lambda: ProbeJail(bwrap="/usr/bin/true", user_namespaces=False),
    )
    result = run_executable_probe(_fixture_source(tmp_path), require_isolation=True)
    assert result.blocked
    assert result.findings[0].code == "probe.isolation-unavailable"
    assert result.operator_details == {"jail": "degraded"}


@pytest.mark.parametrize("times_out", [False, True])
def test_probe_timing_and_scanner_are_persisted(
    database: Database, tmp_path: Path, times_out: bool
) -> None:
    source = _fixture_source(tmp_path)
    if times_out:
        (source / "nodes.py").write_text("import threading\nthreading.Event().wait()\n")
    service = AdmissionService(
        database,
        LocalFilesystemObjectStore(tmp_path / "objects"),
        settings=ServerSettings(probe_timeout_seconds=1 if times_out else 30),
        worker_id="timing-test-worker",
        require_isolation=False,
    )
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    started = time.monotonic()
    assert service.run_once()
    total = time.monotonic() - started
    status = service.status(candidate_id)
    assert status.status == ("retrying" if times_out else "accepted")
    with database.session() as session:
        run = session.scalar(
            select(ReleaseScanRunRecord).where(
                ReleaseScanRunRecord.candidate_id == candidate_id,
                ReleaseScanRunRecord.stage == "executable_probe",
            )
        )
        assert run is not None and run.operator_details is not None
        assert run.attempt == 1
        assert run.operator_details["scannerHost"] == socket.gethostname()
        assert run.operator_details["scannerWorker"] == "timing-test-worker"
        elapsed = run.operator_details["elapsedSeconds"]
        assert isinstance(elapsed, float) and 0 < elapsed <= total
        if times_out:
            assert elapsed >= 1
            finding = next(f for f in status.findings if f.code == "probe.timeout")
            assert finding.message == f"Executable probe exceeded 1s (elapsed {elapsed:.6f}s)."


@pytest.mark.parametrize("stage", ["install", "probe"])
@pytest.mark.parametrize("recovers", [False, True])
@pytest.mark.parametrize("crashes", [0, 2])
def test_scan_timeouts_retry_same_candidate_until_success_or_exhaustion(
    database: Database,
    database_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    recovers: bool,
    crashes: int,
) -> None:
    service = _service(database, tmp_path)
    principals = PrincipalRepository(database)
    now = datetime.now(UTC)
    principals.register_user("publisher")
    principals.register_publisher("publisher", "publisher", now.isoformat())
    secret, _ = principals.mint_token(
        "publisher", "publisher", now.isoformat(), (now + timedelta(hours=1)).isoformat()
    )
    archive = _archive(tmp_path)
    candidate = service.submit(
        archive, pack_name="example-pack", version="1.2.3", publisher="publisher"
    )
    failures = 2 if recovers else 3
    code = "probe.dependencies-unresolved" if stage == "install" else "probe.timeout"
    limit = 300 if stage == "install" else 30

    def probe(root: Path, **kwargs: Any) -> StageResult:
        nonlocal failures
        if failures:
            failures -= 1
            return StageResult(
                (AdmissionFinding(code, "error", "block", "Stage passed its time limit."),),
                operator_details={"timedOut": True, "returnCode": -9},
            )
        return run_executable_probe(root, **kwargs)

    monkeypatch.setattr(execution_module, "run_executable_probe", probe)
    with _client(database_url, tmp_path / "objects") as client:
        for attempt in range(1, 4):
            if attempt == 2:
                for _ in range(crashes):
                    interrupted = service.claim()
                    assert interrupted is not None
                    with database.session() as session, session.begin():
                        row = session.get(ReleaseCandidateRecord, candidate)
                        assert row is not None
                        row.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
            claim = service.claim()
            assert claim is not None and claim.id == candidate
            assert service.status(candidate).status == "scanning"
            assert service.status(candidate).reason is None
            service.process(claim)
            response = client.get(
                f"/v1/publish/{candidate}", headers={"Authorization": f"Bearer {secret}"}
            )
            assert response.status_code == 200
            payload = response.json()
            assert payload["candidateId"] == str(candidate)
            assert payload["artifactDigest"] == artifact_digest(archive)
            assert payload["attempts"] == attempt + (crashes if attempt >= 2 else 0)
            if attempt < 3:
                assert payload["status"] == "retrying"
                assert f"{limit}s" in payload["reason"]
                assert client.get("/v1/packs/example-pack/versions/1.2.3").status_code == 404
            else:
                assert payload["status"] == ("accepted" if recovers else "rejected")
                if recovers:
                    assert payload["reason"] is None
                    assert client.get("/v1/packs/example-pack/versions/1.2.3").status_code == 200
                else:
                    assert f"{limit}s" in payload["reason"]
                    assert "3 attempts" in payload["reason"]
        assert service.claim() is None


@pytest.mark.parametrize("failure", ["install", "import", "killed"])
def test_pack_failures_reject_without_retry(
    database: Database,
    tmp_path: Path,
    probe_package_index: tuple[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    source = _fixture_source(tmp_path)
    if failure == "install":
        manifest = source / "dinkster-pack.toml"
        manifest.write_text(
            manifest.read_text().replace(
                "[pack]\n", '[pack]\nrequires = ["probe-dependency==99"]\n'
            )
        )
    elif failure == "import":
        (source / "nodes.py").write_text('raise RuntimeError("broken pack")\n')
    else:
        monkeypatch.setattr(
            execution_module,
            "run_executable_probe",
            lambda *args, **kwargs: StageResult(
                (
                    AdmissionFinding(
                        "probe.dependencies-unresolved", "error", "block", "Installer was killed."
                    ),
                ),
                operator_details={"timedOut": False, "returnCode": -9},
            ),
        )
    service = AdmissionService(
        database,
        LocalFilesystemObjectStore(tmp_path / "objects"),
        settings=ServerSettings(probe_package_index_url=probe_package_index[0]),
        require_isolation=False,
    )
    candidate = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate)
    assert status.status == "rejected" and status.attempts == 1
    assert status.reason == (
        "entry.unresolvable" if failure == "import" else "probe.dependencies-unresolved"
    )
    assert service.claim() is None


@pytest.fixture
def probe_package_index(tmp_path: Path) -> Iterator[tuple[str, list[str]]]:
    package = tmp_path / "index" / "probe-dependency"
    package.mkdir(parents=True)
    requests: list[str] = []

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            super().do_GET()

        def do_HEAD(self) -> None:
            requests.append(self.path)
            super().do_HEAD()

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(package.parent)))
    files = {
        "probe_dependency.py": "VALUE = 83\n",
        "dependency-startup.pth": "import sys; sys.stderr.write('UNTRUSTED_STARTUP')\n",
        "dinkster_workers/__init__.py": "raise RuntimeError('counterfeit harness imported')\n",
        "dinkster_workers/_doctor_probe.py": "raise RuntimeError('counterfeit probe imported')\n",
        "probe_dependency-1.0.dist-info/METADATA": (
            "Metadata-Version: 2.1\nName: probe-dependency\nVersion: 1.0\n"
        ),
        "probe_dependency-1.0.dist-info/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: registry-test\nRoot-Is-Purelib: true\n"
            "Tag: py3-none-any\n"
        ),
    }
    links = []
    for version in ("1.0", "2.0"):
        wheel = package / f"probe_dependency-{version}-py3-none-any.whl"
        entries = {
            name.replace("1.0", version): data.replace(
                "\nVersion: 1.0\n", f"\nVersion: {version}\n"
            )
            for name, data in files.items()
        }
        if version == "2.0":
            entries[f"probe_dependency-{version}.dist-info/METADATA"] += (
                f"Requires-Dist: forbidden @ http://127.0.0.1:{server.server_port}"
                "/forbidden-1.0-py3-none-any.whl\n"
            )
        with zipfile.ZipFile(wheel, "w") as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
            record = f"probe_dependency-{version}.dist-info/RECORD"
            archive.writestr(record, "".join(f"{name},,\n" for name in entries) + f"{record},,\n")
        links.append(f'<a href="{wheel.name}">{wheel.name}</a>')
    package.joinpath("index.html").write_text("\n".join(links))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("extra", (False, True))
@pytest.mark.parametrize("version", ("1.0", "2.0", "9.9"))
def test_probe_installs_declared_dependencies_and_cleans_environment(
    tmp_path: Path, probe_package_index: tuple[str, list[str]], version: str, extra: bool
) -> None:
    index_url, requests = probe_package_index
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    if extra:
        manifest.write_text(
            manifest.read_text()
            + f'\n[pack.extra-requires]\ncpu = ["probe-dependency=={version}"]\n'
            + 'cuda = ["probe-dependency==99.0"]\n'
        )
    else:
        manifest.write_text(
            manifest.read_text().replace(
                "[pack]\n", f'[pack]\nrequires = ["probe-dependency=={version}"]\n'
            )
        )
    nodes = source / "nodes.py"
    nodes.write_text(
        "import probe_dependency\nprint('DEPENDENCY_FILE=' + probe_dependency.__file__)\n"
        "from probe_dependency import VALUE\n"
        + nodes.read_text().replace("version=2,", "version=VALUE,")
    )
    result = run_executable_probe(
        source,
        settings=ServerSettings(probe_package_index_url=index_url),
        require_isolation=False,
    )
    if version != "1.0":
        assert result.blocked
        assert result.findings[0].code == "probe.dependencies-unresolved"
        assert result.operator_details is not None
        assert result.operator_details["returnCode"] != 0
        assert result.operator_details["timedOut"] is False
        assert result.operator_details["limitedStream"] is None
        assert "probe-dependency" in result.operator_details["stderrTail"]
        assert (
            len(result.operator_details["stderrTail"]) <= ServerSettings().probe_operator_tail_bytes
        )
        assert "probe-dependency" not in result.findings[0].message
    else:
        assert not result.blocked, result
        assert result.data is not None
        assert result.data["schemas"][0]["schemaVersion"] == 83
        assert result.operator_details is not None
        payload = json.loads(result.operator_details["stdoutTail"])
        output = payload["doctorReport"]["import_stdout"]
        dependency_file = Path(output.split("DEPENDENCY_FILE=", 1)[1].splitlines()[0])
        assert dependency_file.is_relative_to(source)
        assert not dependency_file.parent.exists()
        assert result.operator_details["stderrTail"] == ""
    assert "probe_dependency" not in sys.modules
    assert not any(path.startswith("/forbidden-") for path in requests)


def test_probe_rejects_direct_dependency_urls(tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(
        manifest.read_text().replace(
            "[pack]\n", '[pack]\nrequires = ["example @ file:///outside-probe.whl"]\n'
        )
    )
    result = run_executable_probe(source, require_isolation=False)
    assert result.blocked
    assert result.findings[0].code == "probe.dependencies-invalid"


def test_probe_output_limit_blocks_without_buffering_unbounded_output(tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text('import os\nos.write(1, b"x" * 4097)\n' + nodes.read_text())
    result = run_executable_probe(
        source,
        settings=ServerSettings(
            probe_output_limit_bytes=4096,
            probe_operator_tail_bytes=512,
        ),
        require_isolation=False,
    )
    assert result.blocked
    assert result.findings[0].code == "probe.output-limit"
    assert result.operator_details is not None
    assert result.operator_details["limitedStream"] == "stdout"
    assert len(result.operator_details["stdoutTail"]) <= 512


def test_configured_probe_operator_tail_is_honored(tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text(
        'import os\nos.write(2, b"x" * 1024)\nraise RuntimeError("probe failure")\n'
        + nodes.read_text()
    )
    result = run_executable_probe(
        source,
        settings=ServerSettings(
            probe_output_limit_bytes=4096,
            probe_operator_tail_bytes=512,
        ),
        require_isolation=False,
    )
    assert result.blocked
    assert result.operator_details is not None
    assert result.operator_details["stderrTail"] == "x" * 512


def test_non_utf8_probe_stderr_becomes_block_finding(tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text('import os\nos.write(2, b"\\xff")\n' + nodes.read_text())
    result = run_executable_probe(source, require_isolation=False)
    assert result.blocked
    assert result.findings[0].code == "probe.failed"
    assert result.operator_details is not None
    assert "\ufffd" in result.operator_details["stderrTail"]


def test_probe_output_is_operator_only_and_finding_is_sanitized(
    database: Database, tmp_path: Path
) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text(
        "import os\n"
        'PROBE_ECHO = "ENV_ECHO:" + os.environ["PATH"]\n'
        "os.write(2, PROBE_ECHO.encode())\n"
        "raise RuntimeError(PROBE_ECHO)\n" + nodes.read_text()
    )
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    _assert_rejected(service, candidate_id, "probe.failed")
    status = service.status(candidate_id)
    assert all("ENV_ECHO" not in finding.message for finding in status.findings)
    with database.session() as session:
        run = session.scalar(
            select(ReleaseScanRunRecord).where(
                ReleaseScanRunRecord.candidate_id == candidate_id,
                ReleaseScanRunRecord.stage == "executable_probe",
            )
        )
        assert run is not None and run.operator_details is not None
        assert "ENV_ECHO" in run.operator_details["stderrTail"]


def test_accepted_probe_signal_cannot_publish_pack_output(
    database: Database, tmp_path: Path
) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text('import os\nprint("ENV_ECHO:" + os.environ["PATH"])\n' + nodes.read_text())
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate_id)
    assert status.status == "accepted"
    assert any(finding.code == "import.side-effect-output" for finding in status.findings)
    assert all("ENV_ECHO" not in finding.message for finding in status.findings)
    with database.session() as session:
        candidate_run = session.scalar(
            select(ReleaseScanRunRecord).where(
                ReleaseScanRunRecord.candidate_id == candidate_id,
                ReleaseScanRunRecord.stage == "executable_probe",
            )
        )
        assert candidate_run is not None and candidate_run.operator_details is not None
        assert "ENV_ECHO" in candidate_run.operator_details["stdoutTail"]
        public_runs = list(
            session.scalars(
                select(ReleaseScanRunRecord).where(
                    ReleaseScanRunRecord.release_id.is_not(None),
                    ReleaseScanRunRecord.accepted.is_(True),
                )
            )
        )
        assert public_runs
        assert all(run.operator_details is None for run in public_runs)


def test_probe_structured_failure_exposes_only_allowed_exception_type(tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    nodes = source / "nodes.py"
    nodes.write_text(
        nodes.read_text().replace(
            "PACK_NODES = [Resize, Save]\n",
            "class ProbeNodes(list):\n"
            "    iterations = 0\n\n"
            "    def __iter__(self):\n"
            "        self.iterations += 1\n"
            "        if self.iterations == 2:\n"
            '            raise RuntimeError("ENV_ECHO:pack-controlled")\n'
            "        return super().__iter__()\n\n\n"
            "PACK_NODES = ProbeNodes([Resize, Save])\n",
        )
    )
    result = run_executable_probe(source, require_isolation=False)
    assert result.blocked
    assert result.findings[0].code == "probe.failed"
    assert result.findings[0].message == "Executable probe failed with RuntimeError."
    assert "ENV_ECHO" not in result.findings[0].message


def test_good_candidate_is_private_until_promoted_and_then_uses_catalog_reads(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    archive = _archive(tmp_path)
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3")
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/example-pack").status_code == 404
        assert client.get("/v1/packs/example-pack/versions/1.2.3").status_code == 404
        assert client.get(f"/v1/artifacts/{artifact_digest(archive)}").status_code == 404
        assert service.status(candidate_id).status == "queued"

        assert service.run_once()

        status = service.status(candidate_id)
        assert status.status == "accepted"
        assert client.get("/v1/packs/example-pack").status_code == 200
        assert client.get("/v1/packs/example-pack/versions/1.2.3").status_code == 200
        schemas = client.get("/v1/packs/example-pack/versions/1.2.3/schemas")
        assert schemas.status_code == 200
        assert len(schemas.json()["schemas"]) == 2
        ticket = client.post("/v1/packs/example-pack/versions/1.2.3/download-tickets")
        assert ticket.status_code == 200
        assert client.get(ticket.json()["url"]).content == archive
        assert not (tmp_path / "objects" / quarantine_object_key(candidate_id)).exists()


def test_failed_object_promotion_is_retried_without_exposing_release(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    class FailOnceObjectStore(LocalFilesystemObjectStore):
        fail_promotion = True

        def put(self, key: str, data: bytes) -> None:
            if self.fail_promotion and key.startswith("artifacts/"):
                self.fail_promotion = False
                raise ObjectStoreError("synthetic promotion failure")
            super().put(key, data)

    store = FailOnceObjectStore(tmp_path / "objects")
    service = AdmissionService(database, store, require_isolation=False)
    archive = _archive(tmp_path)
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3")

    assert service.run_once()
    status = service.status(candidate_id)
    assert (status.status, status.reason) == ("promoting", "artifact-promotion-retry")
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/example-pack").status_code == 404
    with database.session() as session, session.begin():
        outbox = session.scalar(select(OutboxRecord))
        assert outbox is not None
        assert (outbox.state, outbox.attempts) == ("pending", 1)
        outbox.available_at = outbox.created_at

    principals = PrincipalRepository(database)
    principals.register_user("responder")
    principals.add_operator("responder", "responder", datetime.now(UTC).isoformat())
    security = SecurityRepository(database, "https://registry.example")
    security.set_role(actor="responder", user="responder", enabled=True, reason="response")
    control = UploadChange(
        subject_type="pack", subject="example-pack", stopped=True, reason="review queued activation"
    )
    security.set_uploads(actor="responder", change=control)
    assert service.run_once()
    assert (service.status(candidate_id).status, service.status(candidate_id).reason) == (
        "promoting",
        "uploads-stopped",
    )
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/example-pack").status_code == 404
    assert store.exists(quarantine_object_key(candidate_id))
    security.set_uploads(actor="responder", change=control.model_copy(update={"stopped": False}))
    with database.session() as session, session.begin():
        outbox = session.scalar(
            select(OutboxRecord).where(OutboxRecord.topic == "artifact.promote")
        )
        assert outbox is not None
        outbox.available_at = outbox.created_at

    assert service.run_once()
    assert service.status(candidate_id).status == "accepted"
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/example-pack").status_code == 200


@pytest.mark.parametrize("authority_change", ["none", "revoke", "transfer", "publisher-transfer"])
def test_security_maintenance_keeps_owner_and_rechecks_authority(
    database: Database, database_url: str, tmp_path: Path, authority_change: str
) -> None:
    class HeldPromotionStore(LocalFilesystemObjectStore):
        hold = True

        def put(self, key: str, data: bytes) -> None:
            if self.hold and key.startswith("artifacts/"):
                raise ObjectStoreError("hold activation to change authority")
            super().put(key, data)

    store = HeldPromotionStore(tmp_path / "objects")
    store.hold = False
    seed_fixtures(database, store)
    store.hold = True
    principals = PrincipalRepository(database)
    now = datetime.now(UTC)
    for actor in ("publisher", "responder", "outsider"):
        principals.register_user(actor)
        principals.register_publisher(actor, actor, now.isoformat())
    principals.add_operator("responder", "responder", now.isoformat())
    responder_secret, responder_token = principals.mint_token(
        "responder", "responder", now.isoformat(), (now + timedelta(hours=1)).isoformat()
    )
    publisher_secret, publisher_token = principals.mint_token(
        "publisher", "publisher", now.isoformat(), (now + timedelta(hours=1)).isoformat()
    )
    security = SecurityRepository(database, "https://registry.example")
    security.set_role(actor="responder", user="responder", enabled=True, reason="response")
    with database.session() as session, session.begin():
        pack = session.scalar(select(PackRecord).where(PackRecord.name == "example-pack"))
        assert pack is not None
        pack.publisher_id = "publisher"
        pack_id = pack.id
        owner_id = pack.owner_id
        for grant in session.scalars(
            select(NamespaceGrantRecord).where(NamespaceGrantRecord.pack_id == pack.id)
        ):
            grant.publisher_id = "publisher"
        old_release = session.scalar(select(ReleaseRecord).where(ReleaseRecord.pack_id == pack.id))
        assert old_release is not None
        old_digest, old_state = old_release.artifact_digest, old_release.state
    human = PublisherIdentity(subject="responder", actor="responder", name="responder")
    outsider = PublisherIdentity(subject="outsider", actor="outsider", name="outsider")
    for credential, name, reason in (
        (responder_token, "example-pack", "repair"),
        (responder_token, "example-pack", None),
        (human, "example-pack", None),
        (human, "example-pack", "  "),
        (human, "absent-pack", "repair"),
        (outsider, "example-pack", "repair"),
    ):
        with pytest.raises(RegistryError), security.transaction() as session:
            security.authorize_upload(session, credential, name, reason)
    with security.transaction() as session:
        authorization = security.authorize_upload(
            session,
            publisher_token if authority_change == "publisher-transfer" else human,
            "example-pack",
            None if authority_change == "publisher-transfer" else "repair input",
        )
    service = AdmissionService(database, store, require_isolation=False)
    candidate_id = service.submit(
        _archive(tmp_path, version="1.2.4"),
        pack_name="example-pack",
        version="1.2.4",
        authorization=authorization,
    )
    assert service.run_once()
    assert service.status(candidate_id).status == "promoting", service.status(candidate_id)
    if authority_change == "revoke":
        security.set_role(actor="responder", user="responder", enabled=False, reason="removed")
        with pytest.raises(RegistryError), security.transaction() as session:
            security.authorize_upload(session, human, "example-pack", "repair")
    if authority_change in {"transfer", "publisher-transfer"}:
        with database.session() as session, session.begin():
            transfer_ownership(
                session,
                actor="responder",
                subject_kind="pack",
                subject_id=str(pack_id),
                expected_owner="publisher",
                target_owner="outsider",
                reason="new maintainer",
                at=now,
            )
    store.hold = False
    with database.session() as session, session.begin():
        outbox = session.scalar(
            select(OutboxRecord).where(OutboxRecord.topic == "artifact.promote")
        )
        assert outbox is not None
        outbox.available_at = now
    assert service.deliver_one_promotion()
    assert service.status(candidate_id).status == (
        "accepted" if authority_change == "none" else "rejected"
    )
    with database.session() as session:
        pack = session.get(PackRecord, pack_id)
        assert pack is not None
        if authority_change in {"transfer", "publisher-transfer"}:
            assert pack.publisher_id == "outsider"
        else:
            assert (pack.publisher_id, pack.owner_id) == ("publisher", owner_id)
        original = session.scalar(
            select(ReleaseRecord).where(
                ReleaseRecord.pack_id == pack_id, ReleaseRecord.version == "1.2.3"
            )
        )
        assert original is not None
        assert (original.artifact_digest, original.state) == (old_digest, old_state)
        update = session.scalar(
            select(ReleaseRecord).where(
                ReleaseRecord.pack_id == pack_id, ReleaseRecord.version == "1.2.4"
            )
        )
        assert update is not None
        assert update.published_by_kind == (
            "interactive" if authority_change == "publisher-transfer" else "registry"
        )
        assert update.state == ("active" if authority_change == "none" else "rejected")
        audit = session.scalar(
            select(AuditEventRecord).where(
                AuditEventRecord.event_type == "release_candidate.submitted",
                AuditEventRecord.subject_id == str(candidate_id),
            )
        )
        assert audit is not None
        assert audit.data["authorization"] == {
            "publisher": "publisher",
            "actor": "publisher" if authority_change == "publisher-transfer" else "responder",
            "token_id": publisher_token.token_id
            if authority_change == "publisher-transfer"
            else None,
            "security_reason": None if authority_change == "publisher-transfer" else "repair input",
        }
    if authority_change in {"transfer", "publisher-transfer"}:
        with pytest.raises(RegistryError), security.transaction() as session:
            security.authorize_upload(session, publisher_token, "example-pack", None)
        return
    with security.transaction() as session:
        ordinary = security.authorize_upload(session, publisher_token, "example-pack", None)
    assert ordinary.publisher == "publisher" and ordinary.security_reason is None
    if authority_change == "none":
        notice = security.change(
            actor="responder",
            change=NoticeChange(
                operation="issue",
                release=SecurityRelease(
                    pack="example-pack", version="1.2.4", artifact_digest=update.artifact_digest
                ),
                expected_revision=0,
                state="vulnerable",
                reason="review",
                message="details",
                incident="case",
            ),
        )
        control = UploadChange(
            subject_type="pack", subject="example-pack", stopped=True, reason="pause"
        )
        security.set_uploads(actor="responder", change=control)
        with _client(database_url, tmp_path / "objects") as client:
            detail = client.get("/v1/packs/example-pack/versions/1.2.4")
            assert detail.status_code == 200
            assert detail.json()["publishedBy"]["kind"] == "registry"
            artifact_url = "/v1/artifacts/" + detail.json()["artifact"]["digest"]
            retained = client.get(artifact_url).content
            yank_url = "/v1/publish/example-pack/versions/1.2.4/yank"
            assert client.post(yank_url, json={"reason": "withdraw"}).status_code == 401
            assert (
                client.post(
                    yank_url,
                    json={"reason": "withdraw"},
                    headers={"Authorization": f"Bearer {responder_secret}"},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    yank_url,
                    json={"reason": " "},
                    headers={"Authorization": f"Bearer {publisher_secret}"},
                ).status_code
                == 403
            )
            yanked = client.post(
                "/v1/publish/example-pack/versions/1.2.4/yank",
                json={"reason": "Publisher withdrew registry maintenance release"},
                headers={"Authorization": f"Bearer {publisher_secret}"},
            )
            assert yanked.status_code == 200, yanked.text
            assert client.get(artifact_url).content == retained
            assert client.get("/v1/packs/example-pack/versions/1.2.4").json()["state"] == "yanked"
            assert security.history() == (notice,)
        with database.session() as session:
            audit = session.scalar(
                select(AuditEventRecord).where(AuditEventRecord.event_type == "release.yanked")
            )
            assert audit is not None and audit.data == {
                "actor": "publisher",
                "reason": "Publisher withdrew registry maintenance release",
            }
        security.set_uploads(
            actor="responder", change=control.model_copy(update={"stopped": False})
        )
        publisher_source = tmp_path / "ordinary"
        publisher_source.mkdir()
        own_candidate = service.submit(
            _archive(publisher_source, version="1.2.5"),
            pack_name="example-pack",
            version="1.2.5",
            authorization=ordinary,
        )
        assert service.run_once()
        assert service.status(own_candidate).status == "accepted", service.status(own_candidate)
    principals.revoke_token(publisher_token.token_id, "publisher", now.isoformat(), "replaced")
    with pytest.raises(RegistryError, match="no longer authorized"):
        service.submit(
            b"unused archive",
            pack_name="example-pack",
            version="1.2.6",
            authorization=ordinary,
        )


def test_tampered_object_rejects_on_digest_and_stays_private(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    archive = _archive(tmp_path)
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3")
    path = tmp_path / "objects" / quarantine_object_key(candidate_id)
    tampered = bytearray(path.read_bytes())
    tampered[len(tampered) // 2] ^= 1
    path.write_bytes(tampered)
    _assert_rejected(service, candidate_id, "integrity.digest-mismatch")
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/example-pack").status_code == 404


def test_malformed_zip_rejects(database: Database, tmp_path: Path) -> None:
    service = _service(database, tmp_path)
    data = b"not a zip archive"
    candidate_id = service.submit(data, pack_name="broken-pack", version="1.0")
    _assert_rejected(service, candidate_id, "wheel.required")


def test_path_traversal_entry_rejects(database: Database, tmp_path: Path) -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, payload in (
            ("../escape.py", b"pass\n"),
            ("dinkster-pack.toml", b"[pack]\nname='unsafe-pack'\n"),
        ):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, payload)
    service = _service(database, tmp_path)
    candidate_id = service.submit(output.getvalue(), pack_name="unsafe-pack", version="1.0")
    _assert_rejected(service, candidate_id, "wheel.invalid")


@pytest.mark.parametrize(
    ("submitted_name", "submitted_version", "code"),
    (
        ("other-pack", "1.2.3", "wheel.distribution-name"),
        ("example-pack", "1.2.4", "wheel.invalid"),
    ),
)
def test_wheel_name_and_version_match_submission(
    database: Database,
    tmp_path: Path,
    submitted_name: str,
    submitted_version: str,
    code: str,
) -> None:
    service = _service(database, tmp_path)
    archive = _archive(tmp_path)
    candidate_id = service.submit(archive, pack_name=submitted_name, version=submitted_version)
    _assert_rejected(service, candidate_id, code)


@pytest.mark.parametrize("submitted_version", ("1.2.3", "1.2.4"))
def test_declared_pack_version_matches_submission_and_retains_engine_range(
    database: Database, tmp_path: Path, submitted_version: str
) -> None:
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(
        manifest.read_text().replace("[pack]\n", '[pack]\nversion = "1.2.3"\nengine = ">=5,<6"\n')
    )
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source),
        pack_name="example-pack",
        version=submitted_version,
    )
    if submitted_version != "1.2.3":
        _assert_rejected(service, candidate_id, "wheel.invalid")
        return
    assert service.run_once()
    assert service.status(candidate_id).status == "accepted"
    with database.session() as session:
        release = session.scalar(select(ReleaseRecord))
        assert release is not None and release.version == "1.2.3"
        assert release.manifest["dinkster"] == ">=5,<6"


def test_current_release_updates_catalog_presentation(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    principals = PrincipalRepository(database)
    principals.register_user("operator")
    principals.register_publisher("dinkster", "operator", datetime.now(UTC).isoformat())
    service = _service(database, tmp_path)
    client = _client(database_url, tmp_path / "objects")
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    original = manifest.read_text()

    def publish(version: str, presentation: str) -> None:
        manifest.write_text(
            original.replace("[pack]\n", f'[pack]\nversion = "{version}"\nengine = ">=0"\n')
            + presentation
        )
        candidate = service.submit(
            build_registry_fixture_archive(source),
            pack_name="example-pack",
            version=version,
            publisher="dinkster",
        )
        assert service.run_once(deliver_indexes=False)
        assert service.status(candidate).status == "accepted"

    publish("1.0", '\n[pack.presentation]\ndisplay_name = "First Label"\n')
    assert client.get("/v1/packs/example-pack").json()["displayName"] == "First Label"
    publish("1.10", '\n[pack.presentation]\ndisplay_name = "Current Label"\n')
    publish("1.9", '\n[pack.presentation]\ndisplay_name = "Older Label"\n')
    publish("1.11", '\n[pack.presentation]\nabbr = "Badge"\n')
    publish("1.12", '\n[pack.presentation]\ndisplay_name = "' + "x" * 201 + '"\n')
    publish("1.13", "")
    service.indexes.rebuild()
    detail = client.get("/v1/packs/example-pack").json()
    assert detail["latestVersion"] == "1.13"
    assert detail["displayName"] == "Current Label"
    assert client.get("/v1/packs?q=First%20Label").json()["items"] == []
    assert (
        client.get("/v1/packs?q=Current%20Label").json()["items"][0]["displayName"]
        == "Current Label"
    )
    providers = client.get("/v1/nodes/example-pack.resize/providers").json()["providers"]
    assert providers[0]["displayName"] == "Current Label"
    assert (
        client.get("/static/schemas/index.json").json()["items"][0]["displayName"]
        == "Current Label"
    )


@pytest.mark.parametrize("publisher", (None, "dinkster"))
def test_official_claims_require_registry_publisher_and_keep_exact_ids(
    database: Database, tmp_path: Path, publisher: str | None
) -> None:
    principals = PrincipalRepository(database)
    principals.register_user("operator")
    principals.register_publisher("dinkster", "operator", datetime.now(UTC).isoformat())
    source = _fixture_source(tmp_path, "official-pack")
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(
        manifest.read_text()
        .replace("[pack]\n", '[pack]\npublisher = "dinkster"\n')
        .replace(
            'namespaces = ["official-pack"]',
            'namespaces = ["std", "ExampleResize", "ExampleSave"]',
        )
    )
    nodes = source / "nodes.py"
    nodes.write_text(
        nodes.read_text()
        .replace("official-pack.resize", "ExampleResize")
        .replace("official-pack.save", "ExampleSave")
    )
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source),
        pack_name="official-pack",
        version="1.2.3",
        publisher=publisher,
    )
    if publisher is None:
        _assert_rejected(service, candidate_id, "manifest.invalid")
    else:
        assert service.run_once()
        assert service.status(candidate_id).status == "accepted"
        with database.session() as session:
            assert set(session.scalars(select(NamespaceGrantRecord.claim))) == {
                "official-pack",
                "std",
                "ExampleResize",
                "ExampleSave",
            }


@pytest.mark.parametrize("publisher", ("example-org", "other-org", None))
@pytest.mark.parametrize("claim", ("shared-child", "shared-child-grandchild"))
def test_namespace_overlap_is_exclusive_to_a_publisher(
    database: Database, tmp_path: Path, publisher: str | None, claim: str
) -> None:
    principals = PrincipalRepository(database)
    principals.register_user("operator")
    for name in ("example-org", "other-org"):
        principals.register_publisher(name, "operator", datetime.now(UTC).isoformat())
    service = _service(database, tmp_path)
    for name, owner in (
        ("shared", "example-org"),
        (claim, publisher),
    ):
        source = _fixture_source(tmp_path, name)
        candidate = service.submit(
            build_registry_fixture_archive(source),
            pack_name=name,
            version="1.2.3",
            publisher=owner,
        )
        assert service.run_once()
        status = service.status(candidate)
        if name == "shared" or publisher == "example-org":
            assert status.status == "accepted", status
        else:
            assert status.status == "rejected"
            assert any(finding.code == "manifest.invalid" for finding in status.findings)


@pytest.mark.parametrize("publisher", ("example-org", "other-org", None))
@pytest.mark.parametrize(
    ("first_claim", "second_claim"),
    (
        ("shared", "shared-child"),
        ("shared", "shared-child-grandchild"),
        ("shared-child", "shared"),
    ),
)
def test_promotion_rechecks_namespace_grants_after_both_candidates_scan(
    database: Database,
    tmp_path: Path,
    publisher: str | None,
    first_claim: str,
    second_claim: str,
) -> None:
    principals = PrincipalRepository(database)
    principals.register_user("operator")
    for name in ("example-org", "other-org"):
        principals.register_publisher(name, "operator", datetime.now(UTC).isoformat())
    service = _service(database, tmp_path)
    candidates = []
    for name, owner in (
        (first_claim, "example-org"),
        (second_claim, publisher),
    ):
        source = _fixture_source(tmp_path, name)
        (source / "extension.so").write_bytes(b"synthetic native inventory fixture")
        candidate = service.submit(
            build_registry_fixture_archive(source),
            pack_name=name,
            version="1.2.3",
            publisher=owner,
        )
        assert service.run_once()
        assert service.status(candidate).status == "review"
        candidates.append(candidate)

    first = service.resolve_review(
        candidates[0], accepted=True, actor="operator", reason="reviewed"
    )
    assert first.status == "accepted"
    second = service.resolve_review(
        candidates[1], accepted=True, actor="operator", reason="reviewed"
    )
    if publisher == "example-org":
        assert second.status == "accepted", second
    else:
        assert second.status == "rejected", second
        assert any(finding.code == "manifest.version-conflict" for finding in second.findings)
    assert service.status(candidates[0]).status == "accepted"


def test_node_outside_declared_namespace_rejects(database: Database, tmp_path: Path) -> None:
    source = _fixture_source(tmp_path)
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(
        manifest.read_text().replace(
            'namespaces = ["example-pack"]', 'namespaces = ["example-pack.other"]'
        )
    )
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="example-pack", version="1.2.3"
    )
    _assert_rejected(service, candidate_id, "namespace.uncovered")


def test_duplicate_semantic_version_rejects(database: Database, tmp_path: Path) -> None:
    store = LocalFilesystemObjectStore(tmp_path / "objects")
    seed_fixtures(database, store)
    service = AdmissionService(database, store, require_isolation=False)
    archive = _archive(tmp_path, version="1.2.3.0")
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3.0")
    _assert_rejected(service, candidate_id, "manifest.invalid")
    with database.session() as session:
        assert session.scalar(select(func.count()).select_from(ReleaseRecord)) == 2


@pytest.mark.parametrize(
    ("statement", "code"),
    (
        ("from example_pack.helpers import VALUE", "entry.unresolvable"),
        ("from dinkster_nodes_provider._helpers import VALUE", "imports.private-module"),
    ),
    ids=("undeclared-pack", "private-pack"),
)
def test_admission_diagnostics_ignore_concurrent_probe(
    database: Database,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    statement: str,
    code: str,
) -> None:
    probe_directory = tmp_path / "probes"
    probe_directory.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(probe_directory))
    service = _service(database, tmp_path)
    source = _fixture_source(tmp_path, "unrelated-pack")
    nodes = source / "nodes.py"
    nodes.write_text(statement + "\n" + nodes.read_text())
    archive = build_registry_fixture_archive(source)
    control = service.submit(archive, pack_name="unrelated-pack", version="1.2.3")
    assert service.run_once()
    baseline = service.status(control)
    assert baseline.status == "rejected"
    assert any(finding.code == code for finding in baseline.findings), baseline

    sibling = _archive(tmp_path)
    with extracted_wheel(sibling, inspect_wheel(sibling, "example-pack", "1.2.3")):
        candidate = service.submit(archive, pack_name="unrelated-pack", version="1.2.3")
        assert service.run_once()
        concurrent = service.status(candidate)

    assert concurrent.status == baseline.status
    assert sorted((item.code, item.effect) for item in concurrent.findings) == sorted(
        (item.code, item.effect) for item in baseline.findings
    )


def test_active_dependency_is_validated_and_recorded(
    database: Database, tmp_path: Path, probe_package_index: tuple[str, list[str]]
) -> None:
    store = LocalFilesystemObjectStore(tmp_path / "objects")
    service = AdmissionService(
        database,
        store,
        require_isolation=False,
        settings=ServerSettings(probe_package_index_url=probe_package_index[0]),
    )
    helper = _fixture_source(tmp_path)
    helper_manifest = helper / "dinkster-pack.toml"
    helper_manifest.write_text(
        helper_manifest.read_text() + '\n[pack.extra-requires]\ncpu = ["probe-dependency==1.0"]\n'
    )
    (helper / "helpers.py").write_text("from probe_dependency import VALUE\n")
    helper_id = service.submit(
        build_registry_fixture_archive(helper), pack_name="example-pack", version="1.2.3"
    )
    assert service.run_once()
    assert service.status(helper_id).status == "accepted"
    bridge = _fixture_source(tmp_path, "bridge-pack")
    bridge_manifest = bridge / "dinkster-pack.toml"
    bridge_manifest.write_text(
        bridge_manifest.read_text() + '\n[pack.dependencies]\nexample-pack = ">=1,<2"\n'
    )
    (bridge / "helpers.py").write_text("from example_pack.helpers import VALUE\n")
    bridge_id = service.submit(
        build_registry_fixture_archive(bridge), pack_name="bridge-pack", version="1.2.3"
    )
    assert service.run_once()
    assert service.status(bridge_id).status == "accepted", service.status(bridge_id)
    source = _fixture_source(tmp_path, "dependent-pack")
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(manifest.read_text() + '\n[pack.dependencies]\nbridge-pack = ">=1,<2"\n')
    nodes = source / "nodes.py"
    nodes.write_text(
        "from bridge_pack.helpers import VALUE\n"
        + nodes.read_text().replace("version=2,", "version=VALUE,")
    )
    data = build_registry_fixture_archive(source)
    candidate_id = service.submit(data, pack_name="dependent-pack", version="1.2.3")
    assert service.run_once()
    assert service.status(candidate_id).status == "accepted", service.status(candidate_id)
    assert service.run_once()
    schemas = json.loads(store.read("static/packs/dependent-pack/1.2.3/schemas.json"))["schemas"]
    assert (
        next(item for item in schemas if item["nodeType"] == "dependent-pack.resize")["schema"][
            "version"
        ]
        == 83
    )
    with database.session() as session:
        release = session.scalar(
            select(ReleaseRecord)
            .join(PackRecord, PackRecord.id == ReleaseRecord.pack_id)
            .where(PackRecord.name == "dependent-pack")
        )
        assert release is not None
        dependency = session.scalar(
            select(ReleaseDependencyRecord).where(ReleaseDependencyRecord.release_id == release.id)
        )
        assert dependency is not None
        assert (dependency.pack_name, dependency.version_range) == ("bridge-pack", "<2,>=1")
        assert release.manifest["pythonRequirements"] == []
    entry = next(
        item
        for item in json.loads(store.read("static/packs/index.json"))["items"]
        if item["name"] == "dependent-pack"
    )
    (entry,) = json.loads(store.read("static/" + entry["url"]))["items"]
    assert store.read("static/" + entry["wheels"][0]["url"]) == data
    for name, statement, code in (
        ("undeclared-pack", "from example_pack.helpers import VALUE", "entry.unresolvable"),
        (
            "private-pack",
            "from dinkster_nodes_provider._helpers import VALUE",
            "imports.private-module",
        ),
    ):
        refused = _fixture_source(tmp_path, name)
        nodes = refused / "nodes.py"
        nodes.write_text(statement + "\n" + nodes.read_text())
        candidate = service.submit(
            build_registry_fixture_archive(refused), pack_name=name, version="1.2.3"
        )
        assert service.run_once()
        status = service.status(candidate)
        assert status.status == "rejected", status
        assert any(finding.code == code for finding in status.findings), status


@pytest.mark.parametrize("version", ("1.3.dev42", "2.1.dev42"))
def test_active_development_dependency_must_satisfy_version_bounds(
    database: Database, tmp_path: Path, version: str
) -> None:
    service = _service(database, tmp_path)
    dependency = service.submit(
        _archive(tmp_path, version=version), pack_name="example-pack", version=version
    )
    assert service.run_once()
    assert service.status(dependency).status == "accepted"
    source = _fixture_source(tmp_path, "dependent-pack")
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(manifest.read_text() + '\n[pack.dependencies]\nexample-pack = ">=1,<2"\n')
    candidate = service.submit(
        build_registry_fixture_archive(source), pack_name="dependent-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate)
    if version == "1.3.dev42":
        assert status.status == "accepted", status
    else:
        assert status.status == "rejected"
        assert any(finding.code == "manifest.invalid" for finding in status.findings)


def test_missing_dependency_rejects(database: Database, tmp_path: Path) -> None:
    source = _fixture_source(tmp_path, "dependent-pack")
    manifest = source / "dinkster-pack.toml"
    manifest.write_text(manifest.read_text() + '\n[pack.dependencies]\nmissing-pack = ">=1,<2"\n')
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="dependent-pack", version="1.2.3"
    )
    _assert_rejected(service, candidate_id, "manifest.invalid")


def test_doctor_error_rejects(database: Database, tmp_path: Path) -> None:
    source = _fixture_source(tmp_path, "doctor-error")
    nodes = source / "nodes.py"
    nodes.write_text("import dinkster_workers\n" + nodes.read_text())
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="doctor-error", version="1.2.3"
    )
    _assert_rejected(service, candidate_id, "imports.host-machinery")


def test_confirmed_secret_rejects(database: Database, tmp_path: Path) -> None:
    source = _fixture_source(tmp_path, "secret-pack")
    nodes = source / "nodes.py"
    fake_key = "AK" + "IA" + "1234567890ABCDEF"
    nodes.write_text(nodes.read_text() + f'\nFAKE_ACCESS_KEY = "{fake_key}"\n')
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="secret-pack", version="1.2.3"
    )
    _assert_rejected(service, candidate_id, "security.confirmed-secret")


def test_ambiguous_native_file_waits_for_operator_review(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    source = _fixture_source(tmp_path, "native-pack")
    (source / "extension.so").write_bytes(b"synthetic native inventory fixture")
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="native-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate_id)
    assert status.status == "review"
    assert any(
        finding.code == "security.native-binary" and finding.effect == "review"
        for finding in status.findings
    )
    with database.session() as session:
        assert session.scalar(select(func.count()).select_from(ReleaseRecord)) == 0
    with _client(database_url, tmp_path / "objects") as client:
        assert client.get("/v1/packs/native-pack").status_code == 404


def test_nested_archive_waits_for_operator_review(database: Database, tmp_path: Path) -> None:
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("native.so", b"\x7fELF synthetic nested executable")
    source = _fixture_source(tmp_path, "nested-pack")
    (source / "payload.bin").write_bytes(nested.getvalue())
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source), pack_name="nested-pack", version="1.2.3"
    )
    assert service.run_once()
    status = service.status(candidate_id)
    assert status.status == "review"
    assert any(
        finding.code == "security.nested-archive" and finding.effect == "review"
        for finding in status.findings
    )


def test_unexpected_scanner_exception_becomes_block_finding(
    monkeypatch: pytest.MonkeyPatch, database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    candidate_id = service.submit(_archive(tmp_path), pack_name="example-pack", version="1.2.3")

    def fail_integrity(
        data: bytes, declared_size: int, declared_digest: str, name: str, version: str
    ) -> None:
        raise RuntimeError("pack-controlled detail")

    monkeypatch.setattr(admission_module, "run_wheel_integrity", fail_integrity)
    assert service.run_once()
    status = service.status(candidate_id)
    assert (status.status, status.reason) == ("rejected", "scanner.unexpected-error")
    assert all("pack-controlled" not in finding.message for finding in status.findings)


def test_expired_workers_do_not_exhaust_timeout_retries(database: Database, tmp_path: Path) -> None:
    service = _service(database, tmp_path, lease_seconds=60, max_attempts=1)
    candidate_id = service.submit(_archive(tmp_path), pack_name="example-pack", version="1.2.3")
    first = service.claim()
    assert first is not None and first.attempt == 1
    for _ in range(4):
        with database.session() as session, session.begin():
            candidate = session.get(ReleaseCandidateRecord, candidate_id)
            assert candidate is not None
            candidate.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        recovered = service.claim()
        assert recovered is not None and recovered.id == candidate_id
    with pytest.raises(LeaseLost):
        service.process(first)
    assert recovered is not None
    service.process(recovered)
    status = service.status(candidate_id)
    assert (status.status, status.reason, status.attempts) == ("accepted", None, 5)


def test_running_probe_renews_lease(
    database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _service(database, tmp_path, lease_seconds=1)
    candidate_id = service.submit(_archive(tmp_path), pack_name="example-pack", version="1.2.3")
    entered = threading.Event()
    release = threading.Event()

    def held_probe(root: Path, **kwargs: Any) -> StageResult:
        entered.set()
        assert release.wait(10)
        return run_executable_probe(root, **kwargs)

    monkeypatch.setattr(execution_module, "run_executable_probe", held_probe)
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(service.run_once)
        try:
            assert entered.wait(10)
            with database.session() as session:
                candidate = session.get(ReleaseCandidateRecord, candidate_id)
                assert candidate is not None
                initial_expiry = candidate.lease_expires_at
                assert initial_expiry is not None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with database.session() as session:
                    candidate = session.get(ReleaseCandidateRecord, candidate_id)
                    assert candidate is not None
                    assert candidate.lease_expires_at is not None
                    if candidate.lease_expires_at >= initial_expiry + timedelta(seconds=1):
                        break
                time.sleep(0.02)
            else:
                pytest.fail("running probe did not renew its lease")
            assert not _service(database, tmp_path, worker_id="contender").run_once()
        finally:
            release.set()
        assert future.result(timeout=10)
    status = service.status(candidate_id)
    assert (status.status, status.attempts) == ("accepted", 1)


def test_expired_lease_is_taken_over_after_scanner_sigkill(
    database: Database, database_url: str, tmp_path: Path
) -> None:
    service = _service(database, tmp_path, lease_seconds=1)
    source = _fixture_source(tmp_path, "lease-pack")
    nodes = source / "nodes.py"
    nodes.write_text(nodes.read_text().replace("from dinkster_api.v1", "from dinkster_schema"))
    archive = build_registry_fixture_archive(source)
    candidate_id = service.submit(archive, pack_name="lease-pack", version="1.2.3")
    object_root = str(tmp_path / "objects")
    code = f"""
import time
import dinkster_registry_service.admission as admission
import dinkster_registry_service.scan_execution as execution
from dinkster_registry_service.database import Database
from dinkster_registry_service.object_store import LocalFilesystemObjectStore

def wait_probe(root, *, settings=None, require_isolation=True):
    time.sleep(30)
    raise AssertionError("scanner should have been killed")

execution.run_executable_probe = wait_probe
database = Database({database_url!r})
service = admission.AdmissionService(
    database,
    LocalFilesystemObjectStore(__import__('pathlib').Path({object_root!r})),
    worker_id='killed-worker',
    lease_seconds=1,
    require_isolation=False,
)
service.run_once()
"""
    process = subprocess.Popen([sys.executable, "-c", code])
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with database.session() as session:
            doctor_runs = session.scalar(
                select(func.count())
                .select_from(ReleaseScanRunRecord)
                .where(
                    ReleaseScanRunRecord.candidate_id == candidate_id,
                    ReleaseScanRunRecord.stage == "doctor_static",
                    ReleaseScanRunRecord.attempt == 1,
                )
            )
        if doctor_runs == 1:
            break
        time.sleep(0.02)
    else:
        process.kill()
        process.wait()
        pytest.fail("first scanner did not persist doctor evidence")
    process.kill()
    assert process.wait(timeout=5) < 0
    time.sleep(1.1)

    assert service.run_once()
    status = service.status(candidate_id)
    assert status.status == "accepted"
    assert sum(finding.code == "imports.internal-module" for finding in status.findings) == 2
    with database.session() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(ReleaseRecord)
                .where(ReleaseRecord.version == "1.2.3")
            )
            == 1
        )
        attempts = set(
            session.scalars(
                select(ReleaseScanRunRecord.attempt).where(
                    ReleaseScanRunRecord.candidate_id == candidate_id
                )
            )
        )
        assert attempts == {1, 2}
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxRecord)
                .where(OutboxRecord.topic == "artifact.promote")
            )
            == 1
        )
        candidate = session.get(ReleaseCandidateRecord, candidate_id)
        assert candidate is not None and candidate.release_id is not None


def test_two_workers_promote_ten_candidates_without_duplicates(
    database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    candidate_ids = [
        service.submit(
            _archive(tmp_path, f"concurrent-{index}"),
            pack_name=f"concurrent-{index}",
            version="1.2.3",
        )
        for index in range(10)
    ]

    def work(worker_id: str) -> None:
        worker = _service(database, tmp_path, worker_id=worker_id)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            worker.run_once()
            with database.session() as session:
                terminal = session.scalar(
                    select(func.count())
                    .select_from(ReleaseCandidateRecord)
                    .where(
                        ReleaseCandidateRecord.id.in_(candidate_ids),
                        ReleaseCandidateRecord.status == "accepted",
                    )
                )
            if terminal == 10:
                return
            time.sleep(0.01)
        raise AssertionError("concurrent scanners did not finish")

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(work, f"worker-{index}") for index in range(2)]
        for future in futures:
            future.result()

    with database.session() as session:
        assert session.scalar(select(func.count()).select_from(ReleaseRecord)) == 10
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxRecord)
                .where(OutboxRecord.topic == "artifact.promote")
            )
            == 10
        )
        assert (
            session.scalar(
                select(func.count(func.distinct(ReleaseRecord.pack_id))).select_from(ReleaseRecord)
            )
            == 10
        )


def test_rescan_records_new_evidence_without_changing_bytes(
    database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    archive = _archive(tmp_path)
    candidate_id = service.submit(archive, pack_name="example-pack", version="1.2.3")
    assert service.run_once()
    assert service.status(candidate_id).status == "accepted"
    rescan_id = service.schedule_rescan("example-pack", "1.2.3")
    assert service.run_once()
    assert service.status(rescan_id).status == "accepted"
    with database.session() as session:
        release = session.scalar(select(ReleaseRecord))
        assert release is not None
        assert release.artifact_digest == artifact_digest(archive)
        assert release.next_scan_at is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(ReleaseScanRunRecord)
                .where(ReleaseScanRunRecord.release_id == release.id)
            )
            == 2
        )


@pytest.mark.parametrize("backend", ("sqlite", "postgresql"))
@pytest.mark.parametrize("historical_pin", (False, True), ids=("null-pin", "unindexed-pin"))
def test_explicit_stable_rescan_preserves_original_evidence_and_freezes_new_target(
    tmp_path: Path,
    runtime: RuntimeFixture,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    backend: str,
    historical_pin: bool,
) -> None:
    database = (
        request.getfixturevalue("database")
        if backend == "postgresql"
        else Database(f"sqlite:///{tmp_path / 'rescan.db'}")
    )
    api = next((runtime.mirror / "wheels").glob("dinkster_api-*.whl"))
    api_bytes = api.read_bytes()
    payloads: dict[str, bytes] = {}
    published = []
    targets = []
    for commit in ("a" * 40, "b" * 40):
        document = {
            "format": "dinkster.engine/1",
            "repository": "Kosinkadink/Dinkster",
            "commit": commit,
            "version": distribution_version("dinkster-api"),
            "artifacts": [
                {
                    "name": api.name,
                    "size": len(api_bytes),
                    "sha256": hashlib.sha256(api_bytes).hexdigest(),
                }
            ],
        }
        data = json.dumps(document).encode()
        sha = hashlib.sha256(data).hexdigest()
        path = f"engine/{sha}"
        payloads[f"{path}/release-manifest.json"] = data
        payloads[f"{path}/{api.name}"] = api_bytes
        targets.append({"commit": commit, "manifestDigest": "sha256:" + sha})
        published.append(
            {"commit": commit, "sha256": sha, "version": document["version"], "path": path}
        )

    def read(path: str, limit: int) -> bytes:
        data = json.dumps(published).encode() if path == "engine/index.json" else payloads[path]
        assert len(data) <= limit
        return data

    monkeypatch.setattr(engine_module, "_read_release", read)
    monkeypatch.setattr(admission_module, "current_stable_scan_engine", lambda: targets[1])
    try:
        service = AdmissionService(
            database,
            LocalFilesystemObjectStore(tmp_path / "objects"),
            settings=ServerSettings(),
        )
        original_engine = targets[0] if historical_pin else None
        candidate_id = service.submit(
            _archive(tmp_path),
            pack_name="example-pack",
            version="1.2.3",
            engine=json.dumps(original_engine).encode() if original_engine else None,
        )
        assert service.run_once()
        assert service.status(candidate_id).status == "accepted", service.status(candidate_id)
        with database.session() as session:
            release = session.scalar(select(ReleaseRecord))
            assert release is not None
            original_digest = release.artifact_digest
            original_locks = deepcopy(release.install_locks)
            original_runs = {
                run.id: (deepcopy(run.doctor), deepcopy(run.scan), deepcopy(run.provenance))
                for run in session.scalars(select(ReleaseScanRunRecord))
            }
        published.pop(0)
        rescan_id = service.schedule_rescan("example-pack", "1.2.3", against_current_stable=True)
        monkeypatch.setattr(admission_module, "current_stable_scan_engine", lambda: targets[0])
        assert service.status(rescan_id).scan_engine == targets[1]
        assert service.run_once()
        assert service.status(rescan_id).status == "accepted", service.status(rescan_id)
        with database.session() as session:
            release = session.scalar(select(ReleaseRecord))
            assert release is not None
            assert release.scan_engine == original_engine
            assert release.artifact_digest == original_digest
            assert release.install_locks == original_locks
            rescan = session.scalar(
                select(ReleaseScanRunRecord).where(ReleaseScanRunRecord.stage == "rescan")
            )
            assert rescan is not None and rescan.accepted
            assert rescan.scan["engine"] == targets[1]
            assert rescan.scan["channel"] == "stable"
            assert rescan.scan["candidateId"] == str(rescan_id)
            probe = session.scalar(
                select(ReleaseScanRunRecord).where(
                    ReleaseScanRunRecord.candidate_id == rescan_id,
                    ReleaseScanRunRecord.stage == "executable_probe",
                )
            )
            assert probe is not None and probe.accepted
            for run_id, evidence in original_runs.items():
                run = session.get(ReleaseScanRunRecord, run_id)
                assert run is not None
                assert (run.doctor, run.scan, run.provenance) == evidence
        missing_target_id = service.schedule_rescan(
            "example-pack", "1.2.3", against_current_stable=True
        )
        assert service.run_once()
        failed = service.status(missing_target_id)
        assert failed.status == "rejected"
        assert any(finding.code == "probe.engine-unavailable" for finding in failed.findings)
        with database.session() as session:
            release = session.scalar(select(ReleaseRecord))
            assert release is not None and release.state == "active"
            assert release.scan_engine == original_engine
    finally:
        if backend == "sqlite":
            database.dispose()


def _assert_reviewed_rescan_decision(
    database: Database,
    database_url: str,
    tmp_path: Path,
    *,
    accepted: bool,
) -> None:
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("native.so", b"\x7fELF synthetic nested executable")
    source = _fixture_source(tmp_path, "reviewed-rescan-pack")
    (source / "payload.bin").write_bytes(nested.getvalue())
    service = _service(database, tmp_path)
    candidate_id = service.submit(
        build_registry_fixture_archive(source),
        pack_name="reviewed-rescan-pack",
        version="1.2.3",
    )
    assert service.run_once()
    assert service.status(candidate_id).status == "review"
    assert (
        service.resolve_review(
            candidate_id,
            accepted=True,
            actor="operator",
            reason="initial artifact reviewed",
        ).status
        == "accepted"
    )

    rescan_id = service.schedule_rescan("reviewed-rescan-pack", "1.2.3")
    assert service.run_once()
    assert service.status(rescan_id).status == "review"
    status = service.resolve_review(
        rescan_id,
        accepted=accepted,
        actor="operator",
        reason="rescan reviewed",
    )

    assert status.status == ("accepted" if accepted else "rejected")
    assert status.reason == (None if accepted else "rescan reviewed")
    assert all(finding.code != "manifest.version-conflict" for finding in status.findings)
    with database.session() as session:
        release = session.scalar(select(ReleaseRecord))
        assert release is not None
        assert release.state == ("active" if accepted else "quarantined")
        assert release.state_reason == (None if accepted else "rescan reviewed")
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxRecord)
                .where(OutboxRecord.topic == "artifact.promote")
            )
            == 1
        )
    with _client(database_url, tmp_path / "objects") as client:
        response = client.get("/v1/packs/reviewed-rescan-pack")
        assert response.status_code == (200 if accepted else 404)
        assert service.run_once()
        for key in ("packs/index.json", "locales/index.json"):
            index = client.get(f"/static/{key}")
            assert index.status_code == 200
            assert [item["name"] for item in index.json()["items"]] == (
                ["reviewed-rescan-pack"] if accepted else []
            )


@pytest.mark.parametrize("accepted", (True, False), ids=("accept", "reject"))
def test_postgresql_reviewed_rescan_decision_controls_release_visibility(
    database: Database,
    database_url: str,
    tmp_path: Path,
    accepted: bool,
) -> None:
    _assert_reviewed_rescan_decision(database, database_url, tmp_path, accepted=accepted)


@pytest.mark.parametrize("accepted", (True, False), ids=("accept", "reject"))
def test_sqlite_reviewed_rescan_decision_controls_release_visibility(
    tmp_path: Path, accepted: bool
) -> None:
    database_url = f"sqlite:///{tmp_path / 'registry.db'}"
    database = Database(database_url)
    try:
        _assert_reviewed_rescan_decision(database, database_url, tmp_path, accepted=accepted)
    finally:
        database.dispose()


def test_scanner_claims_queued_candidate_while_another_worker_rewrites_indexes(
    database: Database, tmp_path: Path
) -> None:
    entered = threading.Event()
    finish = threading.Event()

    class BlockingStore(LocalFilesystemObjectStore):
        def replace_index(self, key: str, data: bytes) -> None:
            if key == "static/packs/index.json":
                entered.set()
                assert finish.wait(10)
            super().replace_index(key, data)

    service = _service(database, tmp_path)
    candidate = service.submit(b"not a wheel", pack_name="invalid-pack", version="1.0.0")
    with ThreadPoolExecutor(max_workers=2) as executor:
        rewrite = executor.submit(
            StaticIndexes(
                database, BlockingStore(tmp_path / "objects"), "http://testserver"
            ).rebuild
        )
        try:
            assert entered.wait(5)
            scan = executor.submit(service.run_once)
            assert scan.result(timeout=2)
            assert service.status(candidate).status == "rejected"
            idle = executor.submit(service.run_once)
            assert idle.result(timeout=2) is False
        finally:
            finish.set()
        assert rewrite.result(timeout=5) == 0


def test_scanner_delivers_accepted_release_while_a_scan_and_queue_remain_busy(
    database: Database, tmp_path: Path
) -> None:
    scanning = threading.Event()
    published = threading.Event()
    finish = threading.Event()

    class BlockingStore(LocalFilesystemObjectStore):
        held_key: str | None = None

        def read(self, key: str, *, max_size: int = MAX_ARTIFACT_SIZE) -> bytes:
            if key == self.held_key:
                scanning.set()
                assert finish.wait(15)
                raise KeyboardInterrupt("stop the disposable scanner")
            return super().read(key, max_size=max_size)

        def replace_index(self, key: str, data: bytes) -> None:
            if key == "static/packs/example-pack/index.json":
                assert scanning.wait(15)
            super().replace_index(key, data)
            if key == "static/packs/example-pack/index.json":
                published.set()

    store = BlockingStore(tmp_path / "objects")
    seed_fixtures(database, store)
    service = AdmissionService(database, store, require_isolation=False)
    first = service.submit(b"invalid", pack_name="held-pack", version="1.0.0")
    second = service.submit(b"invalid", pack_name="queued-pack", version="1.0.0")
    store.held_key = quarantine_object_key(first)
    with database.session() as session, session.begin():
        queue_index_rebuild(session)
    with ThreadPoolExecutor(max_workers=1) as executor:
        scanner = executor.submit(service.run, poll_seconds=0.01)
        try:
            assert scanning.wait(5)
            assert published.wait(5), "static delivery waited for the busy scanner"
            assert service.status(first).status == "scanning"
            assert service.status(second).status == "queued"
            document = json.loads(store.read("static/packs/example-pack/index.json"))
            assert {(row["name"], row["version"]) for row in document["items"]} == {
                ("example-pack", "1.2.3")
            }
        finally:
            finish.set()
            with pytest.raises(KeyboardInterrupt, match="stop the disposable scanner"):
                scanner.result(timeout=10)


def test_continuous_scanner_claims_new_work_while_its_index_writer_is_busy(
    database: Database, tmp_path: Path
) -> None:
    rewriting = threading.Event()
    scanning = threading.Event()
    finish = threading.Event()

    class BlockingStore(LocalFilesystemObjectStore):
        def replace_index(self, key: str, data: bytes) -> None:
            if key == "static/packs/example-pack/index.json":
                rewriting.set()
                assert finish.wait(15)
            super().replace_index(key, data)

        def read(self, key: str, *, max_size: int = MAX_ARTIFACT_SIZE) -> bytes:
            if key.startswith("quarantine/uploads/"):
                scanning.set()
                assert finish.wait(15)
                raise KeyboardInterrupt("stop the disposable scanner")
            return super().read(key, max_size=max_size)

    store = BlockingStore(tmp_path / "objects")
    seed_fixtures(database, store)
    service = AdmissionService(database, store, require_isolation=False)
    with database.session() as session, session.begin():
        queue_index_rebuild(session)
    with ThreadPoolExecutor(max_workers=1) as executor:
        scanner = executor.submit(service.run, poll_seconds=0.01)
        try:
            assert rewriting.wait(5)
            candidate = service.submit(b"invalid", pack_name="new-pack", version="1.0.0")
            assert scanning.wait(5), "new candidate waited behind this worker's index rewrite"
            assert service.status(candidate).status == "scanning"
        finally:
            finish.set()
            with pytest.raises(KeyboardInterrupt, match="stop the disposable scanner"):
                scanner.result(timeout=10)


def test_scanner_claim_precedes_pending_index_and_retains_claim_timestamp(
    database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    candidate = service.submit(b"not a wheel", pack_name="invalid-pack", version="1.0.0")
    with database.session() as session, session.begin():
        queue_index_rebuild(session)
    before = datetime.now(UTC)
    assert service.run_once()
    assert service.status(candidate).status == "rejected"
    with database.session() as session:
        audit = session.scalar(
            select(AuditEventRecord).where(
                AuditEventRecord.event_type == "release_candidate.claimed",
                AuditEventRecord.subject_id == str(candidate),
            )
        )
        assert audit is not None
        assert before <= audit.created_at <= datetime.now(UTC)
        assert audit.data == {"worker": "test-worker", "attempt": 1}
        pending = session.scalar(
            select(OutboxRecord).where(OutboxRecord.topic == "indexes.rebuild")
        )
        assert pending is not None and pending.state == "pending"


def test_burst_admission_publishes_exactly_the_accepted_release_set(
    database: Database, tmp_path: Path
) -> None:
    service = _service(database, tmp_path)
    names = ("burst-alpha", "burst-beta", "burst-gamma")
    candidates = [
        service.submit(_archive(tmp_path, name), pack_name=name, version="1.2.3") for name in names
    ]
    candidates.append(service.submit(b"invalid", pack_name="burst-invalid", version="9.0.0"))
    assert service.run_once()
    assert service.status(candidates[0]).status == "accepted"
    assert service.status(candidates[1]).status == "queued"
    assert not service.object_store.exists("static/packs/index.json")
    assert service.run_once()
    assert service.status(candidates[1]).status == "accepted"
    assert service.status(candidates[2]).status == "queued"
    assert not service.object_store.exists("static/packs/index.json")
    for _ in range(20):
        if not service.run_once():
            break
    else:
        pytest.fail("finite publication burst did not drain")
    assert [service.status(candidate).status for candidate in candidates] == [
        "accepted",
        "accepted",
        "accepted",
        "rejected",
    ]
    payload = json.loads(service.object_store.read("static/packs/index.json"))
    assert {(row["name"], row["latestVersion"]) for row in payload["items"]} == {
        (name, "1.2.3") for name in names
    }
