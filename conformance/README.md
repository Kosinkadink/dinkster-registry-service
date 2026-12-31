# HTTP Conformance Runner

`run.py` checks a running registry containing the two fixture packs. It
browses the catalog, resolves a node provider, verifies conditional GET, and
downloads an artifact whose BLAKE3 digest and size match its ticket. This same
runner is the acceptance gate for PostgreSQL and SQLite deployments.

Start the [local fixture catalog](../README.md#run-locally), then run this
from the repository root in another terminal. Use the server's configured
public base URL if you changed the port.

```sh
uv run --frozen python conformance/run.py http://127.0.0.1:8791
```

All four checks should print `PASS`. If the catalog has extra packages, use
a fresh fixture database or the release mode below. The runner does not seed
or reset the server.

## Published release catalog

For a release catalog, supply the exact `official-packs.lock` matching the
artifacts accepted by its scanner. This example targets a local catalog:

```sh
uv run --frozen python conformance/run.py http://127.0.0.1:8791 \
  --release-lock /path/to/official-packs.lock
```

This mode verifies every locked name appears in the paginated public catalog,
both static indexes contain every name/version/digest, release details are
active with that digest, every advertised node resolves to that locked
provider (including prereleases), and downloaded bytes match the locked
BLAKE3 and ticket size. Catalog pages and both static indexes must return
empty HTTP304 with unchanged ETag/cache policy on conditional GET. Additional
published packs are allowed; missing or mismatched locked releases fail.
The command only reads public metadata and requests download tickets; it does
not seed, publish, rescan or modify the catalog. Default fixture mode retains
its exact two-pack checks.
