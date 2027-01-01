# Dinkster Registry

This FastAPI service hosts node packs and library wheels for
[Dinkster](https://github.com/Kosinkadink/Dinkster). Clients can find a pack
by node type, browse its releases and verify downloads against a BLAKE3 digest.

- To install Dinkster or use packs, start with the
  [Dinkster guide](https://github.com/Kosinkadink/Dinkster/blob/main/README.md).
- To publish a pack, follow [Submit a node pack](https://github.com/Kosinkadink/Dinkster/blob/main/docs/registry-submission.md).
  Claim a publisher name and create a scoped token in your Dinkster account.
  The scanner checks submissions before publication. Passing those checks
  does not guarantee a pack is safe.
- To test a client, contribute to the registry or host a catalog, run the
  local example below.

## Run locally

Use Python 3.12 and uv from the repository root in a POSIX shell. This example
creates a temporary SQLite catalog and object store. It needs no Docker,
publisher account or cloud storage. Choose a free port and keep the server
on loopback.

```sh
env -u GH_TOKEN -u GITHUB_TOKEN uv sync --frozen
fixture=$(mktemp -d) || exit 1
export DINKSTER_DATABASE_URL="sqlite:///$fixture/catalog.db"
export DINKSTER_OBJECT_STORE_ROOT="$fixture/objects"
export DINKSTER_PUBLIC_BASE_URL=http://127.0.0.1:8791
uv run --frozen dinkster-registry seed
uv run --frozen dinkster-registry serve --host 127.0.0.1 --port 8791
```

Open <http://127.0.0.1:8791/docs> to explore the API. In a second terminal
at the repository root, run the [HTTP checks](conformance/README.md):

```sh
uv run --frozen python conformance/run.py http://127.0.0.1:8791
```

Expect four `PASS` lines for browsing, node lookup, cache validation and a
verified download. Stop the server with Ctrl+C. The first shell's `$fixture`
directory contains only this example's data; discard it when finished.
Close that shell to clear its database and storage settings.

Seeding bypasses admission. For PostgreSQL, Docker Compose and a real
[admission exercise](docs/development.md#exercise-admission), use an isolated
development machine. The Compose scanner runs privileged and the registry
port is published on the host.

## Reference and operating notes

- Generated API reference: `/docs`, `/redoc` and `/openapi.json` on the service.
- [Local development and checks](docs/development.md).
- [Publishing, index recovery and scanner operations](docs/operations.md).
- [Production deployment](docs/deployment.md).
- [Signed release notices and independent trust](SECURITY-NOTICES.md).

## Acknowledgements

- [bubblewrap](https://github.com/containers/bubblewrap) isolates the Linux
  probe that loads submitted packs. [uv](https://docs.astral.sh/uv/) installs
  Python dependencies for the probe.
- The registry serves wheels through the
  [simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/)
  and compares versions using [PEP 440](https://peps.python.org/pep-0440/).
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) supplies the content digests
  for pack artifacts and installation locks.
