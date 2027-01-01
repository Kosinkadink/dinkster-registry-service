"""Check the Registry schema before rolling the web Machines."""

import os

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, create_engine, make_url, text
from sqlalchemy.engine import URL

HOST = "dinkster-production-postgres.c7m0kkqooaoh.us-west-1.rds.amazonaws.com"
SERVICE = "dinkster-registry"
CA = "/opt/dinkster/certs/rds/us-west-1-bundle.pem"


def runtime_url(value: str) -> URL:
    url = make_url(value)
    if (
        url.drivername != "postgresql+psycopg"
        or url.host != HOST
        or url.port != 5432
        or url.database != SERVICE
        or url.username != SERVICE
        or not url.password
        or url.query != {"sslmode": "verify-full", "sslrootcert": CA}
    ):
        raise ValueError("Unexpected Registry runtime connection")
    return url


def check_schema(connection: Connection) -> None:
    identity = connection.execute(
        text(
            "SELECT current_database(), current_user, session_user, "
            "current_setting('transaction_read_only')"
        )
    ).one()
    if tuple(identity) != (SERVICE, SERVICE, SERVICE, "on"):
        raise RuntimeError("Unexpected Registry session")
    head = ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()
    if not head or connection.scalars(
        text("SELECT version_num FROM public.alembic_version")
    ).all() != [head]:
        raise RuntimeError("Registry schema does not match this image")


def main() -> int:
    try:
        if os.environ.get("DINKSTER_ENV") != "production":
            raise ValueError("Expected production")
        engine = create_engine(
            runtime_url(os.environ["DINKSTER_DATABASE_URL"]),
            connect_args={
                "connect_timeout": 5,
                "options": "-c default_transaction_read_only=on -c statement_timeout=5000",
            },
        )
        with engine.connect() as connection:
            check_schema(connection)
    except Exception as error:
        # Driver errors can include connection details. Only emit the failure class.
        print(f"Registry RDS preflight failed ({type(error).__name__}); check target and schema")
        return 1
    print("Registry RDS runtime and schema verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
