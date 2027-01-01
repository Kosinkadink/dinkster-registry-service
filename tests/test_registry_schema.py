import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from dinkster_registry_service.check_schema import CA, HOST, SERVICE, runtime_url

URL = f"postgresql+psycopg://{SERVICE}:fixture@{HOST}:5432/{SERVICE}?sslmode=verify-full&sslrootcert={CA}"


def test_release_refuses_untrusted_database_before_connecting() -> None:
    assert runtime_url(URL).username == SERVICE
    for invalid in (
        URL.replace(HOST, "another.us-west-1.rds.amazonaws.com"),
        URL.replace(":5432", ":5433"),
        URL.replace(f"/{SERVICE}?", "/other?"),
        URL.replace(":fixture", "-owner:fixture"),
        URL.replace("verify-full", "require"),
        URL.replace(CA, "/tmp/other.pem"),
        URL + "&host=localhost",
    ):
        with pytest.raises(ValueError):
            runtime_url(invalid)


def test_fly_release_command_withholds_bad_credentials() -> None:
    command = tomllib.loads(Path("fly.toml").read_text())["deploy"]["release_command"]
    result = subprocess.run(
        [sys.executable, *command.split()[1:]],
        env={**os.environ, "DINKSTER_ENV": "production", "DINKSTER_DATABASE_URL": "bad-fixture"},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "Registry RDS preflight failed" in result.stdout
    assert "bad-fixture" not in result.stdout + result.stderr
