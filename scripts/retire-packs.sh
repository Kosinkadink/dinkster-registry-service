#!/usr/bin/env bash
set -euo pipefail
case "$CONFIRMATION" in
  check|retire-33-packs-319-versions-c896a487|resume-objects-c896a487) ;;
  *) exit 2 ;;
esac
test "$GITHUB_REF" = refs/heads/main
test "$GITHUB_RUN_ATTEMPT" = 1
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
test -n "$FLY_API_TOKEN"
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/registry.XXXXXXXX")
trap 'rm -rf -- "$DOCKER_CONFIG"' EXIT
image=registry.fly.io/dinkster-registry@sha256:006858c8b5fe1bc42648f678cf2902656784d15be4d75c9379d386684a0ad006
machine() {
  flyctl machine list --app dinkster-registry --json | python3 -c '
import json, sys
machines = json.load(sys.stdin)
if len(machines) != 2 or not all(
    m["state"] == "started" and m["image_ref"]["digest"] == sys.argv[1]
    and m["config"]["metadata"]["fly_process_group"] == "app"
    and m["checks"] and all(c["status"] == "passing" for c in m["checks"])
    for m in machines
):
    raise SystemExit("Production image or health changed")
print(min(m["id"] for m in machines))' "${image#*@}"
}
storage() {
  # Only the existing app user touches objects. No object credentials enter Actions.
  local receipt
  receipt=$(timeout 900 flyctl ssh console -q --app dinkster-registry --machine "$replica" \
    --user dinkster --pty=false -C "/app/.venv/bin/python -IB - $1" < scripts/d702.py 2>/dev/null)
  test "$receipt" = "verified $1"
}
replica=$(machine)
if [[ "$CONFIRMATION" = resume-objects-c896a487 ]]; then
  storage storage
  echo 'Journal recovery verified.'
  exit 0
fi
flyctl auth docker >/dev/null
docker pull "$image" >/dev/null
storage storage-check
python3 scripts/migrate_image.py --image "$image" --retire check
if [[ "$CONFIRMATION" != check ]]; then
  test "$(machine)" = "$replica"
  python3 scripts/migrate_image.py --image "$image" --retire apply
  echo 'Catalog committed or already recorded. If interrupted, resume from the journal.'
  test "$(machine)" = "$replica"
  storage storage
  echo 'Object cleanup verified.'
fi
