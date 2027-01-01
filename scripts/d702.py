"""One-time catalog retirement. The storage phase never receives the migration login."""

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from dinkster_schema import canonical_claim
from dinkster_supervisor.environment_channel_signatures import verify_channel
from sqlalchemy import delete, select, text

from dinkster_registry_service.admission import quarantine_object_key
from dinkster_registry_service.database import (
    ArtifactRecord,
    AuditEventRecord,
    Database,
    NamespaceGrantRecord,
    PackRecord,
    ReleaseCandidateRecord,
    ReleaseRecord,
    ReleaseScanRunRecord,
)
from dinkster_registry_service.digests import artifact_object_key
from dinkster_registry_service.ids import uuid7
from dinkster_registry_service.indexes import StaticIndexes, queue_index_rebuild
from dinkster_registry_service.pack_locks import (
    iter_install_locks,
    lock_object_key,
    quarantine_lock_key,
)
from dinkster_registry_service.scan_engine import MAX_ENGINE_METADATA, _read_release
from dinkster_registry_service.settings import ServerSettings

PIN = "b98bc74165e0b3805610e12e337cd66d423240bf165a507fe2dd14fb1972daaf"
BEFORE = "34769ed476bd0dbd74d6e0599c4e503601269033ed878930dcc71d3486eb675e"
AFTER = "7d60ce0c1332cdfcb88532b95dff0aa47f193176dd4ffa200e849f16045e15c7"
PLAN = "c896a487d92ec1af72038cfb97ee37125ead03e7cb7632c077db7249fc79f515"


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


KEEP = {
    "dinkster-" + n
    for n in (
        "core media utilities model-families vision 3d nodes-remote nvidia-rtx pack-helpers"
    ).split()
}
GUARDS = {
    "releases": "releases_cannot_be_deleted",
    "release_candidates": "release_candidates_cannot_be_deleted",
    "release_nodes": "release_nodes_are_immutable",
    "artifacts": "artifacts_are_immutable",
    **{
        n: n + "_are_append_only"
        for n in (
            "release_dependencies",
            "release_scan_runs",
            "release_findings",
            "release_attestations",
            "release_cloud_evaluations",
        )
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_feeds():
    for channel, digest in {
        "stable": "42b0fbd60ec6631bf51e4957c4c7c597b009382e5cdd02c63766ff6c3714d8ce",
        "nightly": "4e3e4fe5f8d02e90cee98a593b203cf293ba36c88c5d160fe60ce847944bf175",
    }.items():
        raw = _read_release(f"channels/{channel}.json", 65536)
        engine = verify_channel(raw, channel)["engine"]
        require(hashlib.sha256(raw).hexdigest() == digest, f"{channel} changed")
        manifest = _read_release(engine["locations"][0]["path"], MAX_ENGINE_METADATA)
        require(
            "sha256:" + hashlib.sha256(manifest).hexdigest() == engine["release"], "engine drift"
        )
        require(
            set(json.loads(manifest)["defaultPacks"])
            == KEEP - {"dinkster-pack-helpers", "dinkster-nvidia-rtx"},
            "unexpected defaults",
        )


def verify_guards(s):
    enabled = s.execute(
        text(
            "SELECT c.relname, t.tgname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid "
            "WHERE pg_table_is_visible(c.oid) AND t.tgenabled='O' AND NOT t.tgisinternal "
            "AND t.tgname=ANY(:names)"
        ),
        {"names": list(GUARDS.values())},
    )
    require(set(enabled) == set(GUARDS.items()), "catalog protections differ")


def object_keys(releases, candidates):
    keys = set()
    for r in releases:
        keys.add(artifact_object_key(r.artifact_digest))
        wheel = r.manifest.get("wheel")
        if wheel:
            keys.add(f"static/wheels/{wheel['sha256']}/{wheel['filename']}")
    for c in candidates:
        keys.add(c.object_key)
        keys.add(artifact_object_key(c.declared_digest))
        if c.kind == "upload":
            for variant, _ in iter_install_locks(c.install_locks):
                keys.add(quarantine_lock_key(c.id, variant))
    for row in [*releases, *candidates]:
        for _, lock in iter_install_locks(row.install_locks):
            keys.add(lock_object_key(lock["digest"]))
            keys.add(f"static/locks/{lock['digest'].replace(':', '/')}.json")
    return keys


def candidates_in_catalog(s):
    # Never materialize every historical probe report and node schema in the worker.
    c = ReleaseCandidateRecord
    return s.execute(
        select(
            c.id,
            c.kind,
            c.release_id,
            c.publisher_id,
            c.pack_name,
            c.version,
            c.declared_digest,
            c.object_key,
            c.install_locks,
            c.status,
        )
    ).all()


def migrate(indexes, stable, apply):
    raw = Path(__file__).with_name("d702-targets.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PIN, "inventory changed")
    targets = json.loads(raw)
    require(len(targets) == 33 and not KEEP.intersection(targets), "wrong pack set")
    require(set(stable) == KEEP and indexes.database.is_postgresql, "expected D696 and PostgreSQL")
    with indexes._locked_session() as s:
        if apply:
            s.execute(text("SET LOCAL lock_timeout = '5s'"))
            s.execute(
                text(
                    "LOCK packs, namespace_grants, releases, artifacts, "
                    "release_candidates, outbox IN SHARE ROW EXCLUSIVE MODE"
                )
            )
        packs = {p.name: p for p in s.scalars(select(PackRecord))}
        releases = list(s.scalars(select(ReleaseRecord)))
        candidates = candidates_in_catalog(s)
        current = {(r.pack_id, r.version): r for r in releases if r.state == "active"}
        destinations = {}
        for name, identity in stable.items():
            p = packs[name]
            r = current[p.id, p.latest_version]
            require(
                p.publisher_id == "dinkster" and (r.version, r.artifact_digest) == identity,
                f"not current: {name}",
            )
            for ns in r.manifest["namespaces"]:
                claim = canonical_claim(ns)
                require(claim not in destinations, "ambiguous replacement")
                destinations[claim] = p
        previous = s.scalars(
            select(AuditEventRecord).where(AuditEventRecord.event_type == "registry.d702")
        ).one_or_none()
        if previous:
            require(
                not targets.keys() & packs.keys() and previous.subject_id == PIN,
                "catalog changed since migration",
            )
            verify_retained(s, previous.data)
            return previous.data
        old = {packs[n].id: n for n in targets}
        doomed = [r for r in releases if r.pack_id in old]
        for pid, name in old.items():
            p = packs[name]
            expected = targets[name]
            require(
                p.publisher_id == p.owner_slug == "dinkster" and str(pid) == expected["packId"],
                f"wrong identity: {name}",
            )
            actual = {r.version: r.artifact_digest for r in doomed if r.pack_id == pid}
            require(actual == expected["versions"], f"version drift: {name}")
        require(
            len(doomed) == 319
            and all(not r.manifest.get("wheel", {}).get("library") for r in doomed),
            "unexpected releases",
        )
        identities = {r.id: (old[r.pack_id], r.version, r.artifact_digest) for r in doomed}
        ids = identities.keys()
        linked = [c for c in candidates if c.release_id in ids]
        require(
            all(
                c.publisher_id == "dinkster"
                and (c.pack_name, c.version, c.declared_digest) == identities[c.release_id]
                and c.status in ("accepted", "rejected")
                and c.object_key
                == (
                    quarantine_object_key(c.id)
                    if c.kind == "upload"
                    else artifact_object_key(c.declared_digest)
                )
                for c in linked
            ),
            "unexpected candidate",
        )
        require(
            not any(
                c.pack_name in targets and c.status not in ("accepted", "rejected")
                for c in candidates
            ),
            "publication in progress",
        )
        shared = {canonical_claim(ns) for r in doomed for ns in r.manifest["namespaces"]}
        require(len(shared) == 35 and shared <= destinations.keys(), "replacement claims missing")
        grants = {g.claim: g for g in s.scalars(select(NamespaceGrantRecord))}
        require(
            shared <= grants.keys() and all(grants[k].publisher_id == "dinkster" for k in shared),
            "missing ownership",
        )
        moves = {k: destinations[k] for k, g in grants.items() if g.pack_id in old and k in shared}
        require(
            all(g.pack_id not in old or k in moves for k, g in grants.items()), "unexpected grant"
        )
        expected = {k: (g.pack_id, g.publisher_id, g.owner_id) for k, g in grants.items()}
        require(len(expected) == 696 and fingerprint(expected) == BEFORE, "grant map changed")
        require(shared - set(moves) == {"devices"} and len(moves) == 34, "unexpected claim set")
        byid = {p.id: p for p in packs.values()}
        for claim in shared:
            grant = grants[claim]
            source = byid[grant.pack_id]
            successor = destinations[claim]
            require(
                grant.owner_id == source.owner_id
                and grant.publisher_id
                == source.publisher_id
                == successor.publisher_id
                == "dinkster",
                "source ownership mismatch",
            )
            if claim == "devices":
                require(
                    source.name not in targets
                    and source.name not in KEEP
                    and successor.name == "dinkster-core",
                    "wrong devices incumbent",
                )
                continue
            require(
                source.owner_type == successor.owner_type == "org"
                and source.owner_slug == successor.owner_slug == "dinkster",
                "publisher changed",
            )
            expected[claim] = (successor.id, successor.publisher_id, successor.owner_id)
        require(fingerprint(expected) == AFTER, "unexpected successor ownership")
        kept = [r for r in releases if r.pack_id not in old]
        others = [c for c in candidates if c.release_id not in ids]
        protected = object_keys(kept, others)
        exclusive = object_keys(doomed, linked) - protected
        digests = {
            r.artifact_digest for r in doomed if artifact_object_key(r.artifact_digest) in exclusive
        }
        artifacts = s.scalars(select(ArtifactRecord).where(ArtifactRecord.digest.in_(digests)))
        artifact_keys = {d: artifact_object_key(d) for d in digests}
        legacy = targets["dinkster-vision-rtdetr"]["versions"]
        for version in ("0.0.2", "0.0.3", "0.0.3.dev1793496999"):
            d = legacy[version]
            require(
                any(r.state == "yanked" and r.artifact_digest == d for r in doomed),
                "legacy state changed",
            )
            wheel = artifact_keys[d]
            archive = wheel.removesuffix(".whl") + ".dinksterpack.zip"
            require(archive not in protected, "legacy archive shared")
            exclusive.remove(wheel)
            exclusive.add(archive)
            artifact_keys[d] = archive
        require(
            {a.digest: a.object_key for a in artifacts} == artifact_keys,
            "artifact key changed",
        )
        require(
            not exclusive.intersection(
                s.scalars(
                    select(ArtifactRecord.object_key).where(ArtifactRecord.digest.not_in(digests))
                )
            ),
            "retained artifact shares an object",
        )
        variants = {"cpu", *(v for r in releases for v in r.install_locks)}
        require(
            variants == {"cpu", *(v for r in kept for v in r.install_locks)},
            "retiring an entire base",
        )
        exclusive.update(f"static/packs/{old[r.pack_id]}/{r.version}/schemas.json" for r in doomed)
        for name in targets:
            exclusive.add(f"static/packs/{name}/index.json")
            exclusive.update(f"static/{v}/simple/{name}/index.html" for v in variants)
        plan = {
            "retained": fingerprint(
                sorted(
                    (str(r.id), str(r.pack_id), r.version, r.state, r.artifact_digest) for r in kept
                )
            ),
            "packs": fingerprint(
                sorted(
                    (str(p.id), p.name, str(p.owner_id), p.publisher_id)
                    for p in packs.values()
                    if p.id not in old
                )
            ),
            "protected": fingerprint(sorted(protected)),
            "candidates_kept": fingerprint(sorted(str(c.id) for c in others)),
            "keys": sorted(exclusive),
            "moves": {k: p.name for k, p in moves.items()},
            "artifacts": len(digests),
            "releases": len(ids),
            "candidates": len(linked),
        }
        verify_guards(s)
        if not apply:
            return plan
        require(fingerprint(plan) == PLAN, "live plan changed")
        for k, p in moves.items():
            grants[k].pack_id = p.id
            grants[k].owner_id = p.owner_id
        s.flush()
        # PostgreSQL holds the DDL locks to commit. No other transaction can
        # observe disabled guards, and any error rolls back DDL with the rows.
        for table, trigger in GUARDS.items():
            s.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER {trigger}"))
        s.execute(
            delete(ReleaseScanRunRecord).where(
                ReleaseScanRunRecord.candidate_id.in_([c.id for c in linked])
            )
        )
        s.execute(delete(ReleaseCandidateRecord).where(ReleaseCandidateRecord.release_id.in_(ids)))
        s.execute(delete(ReleaseRecord).where(ReleaseRecord.id.in_(ids)))
        s.execute(delete(PackRecord).where(PackRecord.id.in_(old.keys())))
        s.execute(delete(ArtifactRecord).where(ArtifactRecord.digest.in_(digests)))
        for table, trigger in GUARDS.items():
            s.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER {trigger}"))
        verify_guards(s)
        # Read columns directly: the ORM identity map can hide a database cascade.
        grant = NamespaceGrantRecord
        actual = {
            claim: (pack, publisher, owner)
            for claim, pack, publisher, owner in s.execute(
                select(grant.claim, grant.pack_id, grant.publisher_id, grant.owner_id)
            )
        }
        require(actual == expected, "post-delete namespace grants differ")
        verify_retained(s, plan)
        s.add(
            AuditEventRecord(
                id=uuid7(),
                created_at=datetime.now(UTC),
                event_type="registry.d702",
                subject_type="inventory",
                subject_id=PIN,
                data=plan,
            )
        )
        queue_index_rebuild(s)
        return plan


def verify_retained(s, plan):
    require(fingerprint(plan) == PLAN, "journal differs")
    verify_guards(s)
    grants = {
        g.claim: (g.pack_id, g.publisher_id, g.owner_id)
        for g in s.scalars(select(NamespaceGrantRecord).execution_options(populate_existing=True))
    }
    require(fingerprint(grants) == AFTER, "grant map changed after retirement")
    packs = s.scalars(select(PackRecord).execution_options(populate_existing=True))
    releases = list(s.scalars(select(ReleaseRecord).execution_options(populate_existing=True)))
    candidates = candidates_in_catalog(s)
    require(
        fingerprint(sorted((str(p.id), p.name, str(p.owner_id), p.publisher_id) for p in packs))
        == plan["packs"],
        "retained packs changed",
    )
    require(
        fingerprint(
            sorted(
                (str(r.id), str(r.pack_id), r.version, r.state, r.artifact_digest) for r in releases
            )
        )
        == plan["retained"],
        "retained releases changed",
    )
    require(
        fingerprint(sorted(str(c.id) for c in candidates)) == plan["candidates_kept"],
        "retained candidates changed",
    )
    protected = object_keys(releases, candidates)
    require(fingerprint(sorted(protected)) == plan["protected"], "protected keys changed")
    protected.update(s.scalars(select(ArtifactRecord.object_key)))
    require(protected.isdisjoint(plan["keys"]), "shared object in cleanup")


def storage_snapshot(s, *, check=False):
    s.execute(text("SET LOCAL lock_timeout = '5s'"))
    s.execute(
        text("LOCK packs, namespace_grants, releases, artifacts, release_candidates IN SHARE MODE")
    )
    verify_guards(s)
    journal = s.scalars(
        select(AuditEventRecord).where(AuditEventRecord.event_type == "registry.d702")
    ).one_or_none()
    packs = {p.name: p for p in s.scalars(select(PackRecord))}
    grants = {
        g.claim: (g.pack_id, g.publisher_id, g.owner_id)
        for g in s.scalars(select(NamespaceGrantRecord))
    }
    releases = list(s.scalars(select(ReleaseRecord)))
    candidates = candidates_in_catalog(s)
    protected = object_keys(releases, candidates)
    protected.update(s.scalars(select(ArtifactRecord.object_key)))
    if check:
        require(journal is None and fingerprint(grants) == BEFORE, "unexpected storage catalog")
        return
    require(journal is not None and journal.subject_id == PIN, "missing retirement journal")
    plan = journal.data
    require(fingerprint(plan) == PLAN, "journal differs")
    names = {k.split("/")[2] for k in plan["keys"] if k.startswith("static/packs/")}
    require(len(names) == 33 and names.isdisjoint(packs), "target name reused")
    for claim, name in plan["moves"].items():
        p = packs[name]
        require(
            grants[claim] == (p.id, "dinkster", p.owner_id) and p.publisher_id == "dinkster",
            "successor grant changed",
        )
    return plan["keys"], protected


def cleanup(indexes):
    # A committed journal can outlive a channel update or unrelated submissions.
    # Recheck references under short table locks instead of blocking all writes
    # through the index rebuild and all object-store requests.
    with indexes._locked_session() as s:
        keys, _ = storage_snapshot(s)
    indexes.rebuild()
    store = indexes.object_store

    def remove(key):
        if store.exists(key):
            store.remove(key)
            require(not store.exists(key), f"cleanup incomplete: {key}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        for start in range(0, len(keys), 128):
            with indexes._locked_session() as s:
                _, protected = storage_snapshot(s)
                list(pool.map(remove, set(keys[start : start + 128]) - protected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["check", "apply", "storage-check", "storage"])
    args = parser.parse_args()
    if args.phase != "storage":
        verify_feeds()
    settings = ServerSettings.from_environment()
    indexes = StaticIndexes(
        Database(settings.database_url), settings.create_object_store(), settings.public_base_url
    )
    if args.phase.startswith("storage"):
        require(
            settings.public_base_url == "https://registry.dinkster.org"
            and not settings.missing_s3_settings()
            and indexes.database.engine.url.database == "dinkster-registry",
            "wrong storage environment",
        )
        indexes.object_store.read("static/packs/index.json")
        if args.phase == "storage":
            cleanup(indexes)
        else:
            with indexes._locked_session() as session:
                storage_snapshot(session, check=True)
        print("verified", args.phase)
        raise SystemExit(0)
    lock = Path(__file__).with_name("official-packs.lock").read_bytes()
    require(
        hashlib.sha256(lock).hexdigest()
        == "94c0d8130b4a225921c0b92203e971f7ca4c8e74e250e11fee690dfdb513faeb",
        "wrong lock",
    )
    rows = json.loads(lock)["packs"]
    require(
        len(rows) == len(KEEP) and all(p["publisher"] == "dinkster" for p in rows),
        "unexpected Stable lock",
    )
    plan = migrate(
        indexes,
        {p["pack"]: (p["version"], p["artifactDigest"]) for p in rows},
        args.phase == "apply",
    )
    require(fingerprint(plan) == PLAN, "plan drift")
    print("verified", args.phase, PLAN)
