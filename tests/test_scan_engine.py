from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dinkster_supervisor import environment_artifacts, environment_channel_signatures
from dinkster_supervisor.environment_channel_signatures import sign_channel
from dinkster_supervisor.environment_downloads import read_metadata
from runtime_fixture import RuntimeFixture

import dinkster_registry_service.scan_engine as engine_module
import dinkster_registry_service.scan_runtime as runtime_module
from dinkster_registry_service.scan_engine import ScanEngineError, stage_scan_api
from dinkster_registry_service.scan_runtime import scan_catalog
from dinkster_registry_service.settings import ServerSettings


def _write_manifest(release: Path, manifest: dict[str, Any]) -> dict[str, str]:
    data = json.dumps(manifest).encode()
    (release / "release-manifest.json").write_bytes(data)
    return {"commit": "a" * 40, "manifestDigest": "sha256:" + hashlib.sha256(data).hexdigest()}


def _release(tmp_path: Path) -> tuple[Path, dict[str, Any], dict[str, str]]:
    release = tmp_path / "release"
    release.mkdir()
    wheel = release / "dinkster_api-0.9.1-py3-none-any.whl"
    wheel.write_bytes(b"verified synthetic API artifact")
    manifest = {
        "format": "dinkster.engine/1",
        "repository": "Kosinkadink/Dinkster",
        "commit": "a" * 40,
        "version": "0.9.1",
        "artifacts": [
            {
                "name": wheel.name,
                "size": wheel.stat().st_size,
                "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
            }
        ],
    }
    return release, manifest, _write_manifest(release, manifest)


def test_exact_api_artifact_is_staged_from_trusted_index_or_development_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime: RuntimeFixture
) -> None:
    _, manifest, _ = _release(tmp_path)
    manifest["workerProtocol"] = 11
    mirror = tmp_path / "mirror"
    base_id = runtime.base_ids["linux-cpu"]
    base_path = Path("base/linux-cpu") / base_id[7:] / "manifest.json"
    (mirror / base_path).parent.mkdir(parents=True)
    (mirror / base_path).write_bytes((runtime.mirror / base_path).read_bytes())
    (mirror / "base/linux-cpu/index.json").write_text(
        json.dumps([{"id": base_id, "path": str(base_path.parent)}])
    )
    (mirror / "engine").mkdir()
    index: list[dict[str, Any]] = []
    releases = []
    for version, payload in (("0.9.1", b"stable API"), ("0.9.2", b"nightly API")):
        directory = mirror / "engine" / version
        directory.mkdir()
        name = f"dinkster_api-{version}-py3-none-any.whl"
        (directory / name).write_bytes(payload)
        manifest.update(
            version=version,
            artifacts=[
                {"name": name, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()},
                {"name": "constraints.txt", "size": 0, "sha256": hashlib.sha256(b"").hexdigest()},
            ],
        )
        binding = _write_manifest(directory, manifest)
        directory = directory.rename(mirror / "engine" / binding["manifestDigest"][7:])
        index.append(
            {
                **binding,
                "sha256": binding["manifestDigest"][7:],
                "path": directory.relative_to(mirror).as_posix(),
                "version": version,
            }
        )
        releases.append((binding, directory, version, payload))

    def read(path: str, limit: int) -> bytes:
        if path == "engine/index.json":
            return json.dumps(index).encode()
        data = (mirror / path).read_bytes()
        assert len(data) <= limit
        return data

    monkeypatch.setattr(engine_module, "_read_release", read)
    for _ in range(2):
        (mirror / "engine/index.json").write_text(json.dumps(index))
        for binding, directory, expected_version, payload in releases:
            for local in (None, directory):
                wheel, version = stage_scan_api(binding, tmp_path, development_release=local)
                assert version == expected_version
                assert wheel.read_bytes() == payload
            catalog, variant = scan_catalog(
                binding, {"linux-cpu": {"baseId": base_id}}, mirror=mirror
            )
            assert variant == "linux-cpu"
            assert catalog.channel.engine_release == binding["manifestDigest"]
            assert catalog.channel.engine_version == expected_version
        index.reverse()

    binding = releases[0][0]
    for rows in (
        index[1:],
        [index[0], index[0]],
        [{**index[0], "sha256": "b" * 64}],
        [{**index[0], "commit": "b" * 40}],
    ):
        index[:] = rows
        (mirror / "engine/index.json").write_text(json.dumps(index))
        with pytest.raises(ScanEngineError, match="matching commit and manifest identity"):
            stage_scan_api(binding, tmp_path)
        with pytest.raises(ScanEngineError, match="matching commit and manifest identity"):
            scan_catalog(binding, {"linux-cpu": {"baseId": base_id}}, mirror=mirror)


@pytest.mark.parametrize(
    "fault", ("commit", "repository", "version", "missing", "duplicate", "size", "digest", "native")
)
def test_selected_api_refuses_mismatched_release_inputs(tmp_path: Path, fault: str) -> None:
    release, manifest, _ = _release(tmp_path)
    if fault == "commit":
        manifest["commit"] = "b" * 40
    elif fault == "repository":
        manifest["repository"] = "untrusted/repository"
    elif fault == "version":
        manifest["version"] = "0.9.2"
    elif fault == "missing":
        manifest["artifacts"] = []
    elif fault == "duplicate":
        manifest["artifacts"] *= 2
    elif fault == "size":
        manifest["artifacts"][0]["size"] += 1
    elif fault == "digest":
        manifest["artifacts"][0]["sha256"] = "b" * 64
    elif fault == "native":
        manifest["artifacts"][0]["name"] = "dinkster_api-0.9.1-cp312-cp312-linux_x86_64.whl"
    binding = _write_manifest(release, manifest)
    with pytest.raises(ScanEngineError):
        stage_scan_api(binding, tmp_path, development_release=release)


def test_selected_api_refuses_changed_manifest_or_escaping_local_wheel(tmp_path: Path) -> None:
    release, manifest, binding = _release(tmp_path)
    (release / "release-manifest.json").write_bytes(b"changed")
    with pytest.raises(ScanEngineError, match="manifest digest"):
        stage_scan_api(binding, tmp_path, development_release=release)
    binding = _write_manifest(release, manifest)
    wheel = release / manifest["artifacts"][0]["name"]
    wheel.unlink()
    wheel.symlink_to(tmp_path / "outside.whl")
    with pytest.raises(ScanEngineError, match="escapes"):
        stage_scan_api(binding, tmp_path, development_release=release)


def test_local_engine_override_is_forbidden_outside_development(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="only in development"):
        ServerSettings(environment="production", probe_engine_release=tmp_path)


def test_stable_rescan_selection_requires_authenticated_channel_and_never_falls_back(
    runtime: RuntimeFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    monkeypatch.setattr(
        environment_channel_signatures,
        "CHANNEL_KEYS",
        {"sha256:" + hashlib.sha256(public).hexdigest(): public},
    )
    document = json.loads((runtime.mirror / "channels/main.json").read_bytes())
    document["base"] = {"linux-cpu": document["base"]["linux-cpu"]}
    envelope = sign_channel(document, "stable", key)

    def read(origin: str, path: str) -> bytes:
        if path == "channels/stable.json":
            return envelope
        return read_metadata(origin, path)

    monkeypatch.setattr(environment_artifacts, "read_metadata", read)
    monkeypatch.setattr(runtime_module, "ENGINE_ORIGIN", str(runtime.mirror))
    assert runtime_module.current_stable_scan_engine() == runtime.engine_binding
    for invalid_envelope in (
        json.dumps(document).encode(),
        sign_channel(document, "nightly", key),
        envelope.replace(b'"minimumDesktopVersion":"0.0.0"', b'"minimumDesktopVersion":"1.0.0"'),
    ):
        envelope = invalid_envelope
        with pytest.raises(ValueError, match="valid trusted channel"):
            runtime_module.current_stable_scan_engine()
    with pytest.raises(ScanEngineError, match="exact scan engine"):
        scan_catalog(
            None, {"linux-cpu": {"baseId": runtime.base_ids["linux-cpu"]}}, mirror=runtime.mirror
        )
    with pytest.raises(ScanEngineError, match="matching commit and manifest identity"):
        scan_catalog(
            {"commit": "f" * 40, "manifestDigest": "sha256:" + "f" * 64},
            {"linux-cpu": {"baseId": runtime.base_ids["linux-cpu"]}},
            mirror=runtime.mirror,
        )
