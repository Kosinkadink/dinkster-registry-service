"""Preserve schema strings and lookup keys containing escaped NUL."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261220_0012"
down_revision: str | None = "20261112_0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "release_candidates",
        "schemas",
        type_=sa.JSON(),
        existing_type=postgresql.JSONB(),
        postgresql_using="schemas::json",
    )
    op.alter_column(
        "release_nodes",
        "schema",
        type_=sa.JSON(),
        existing_type=postgresql.JSONB(),
        postgresql_using="schema::json",
    )


def downgrade() -> None:
    # PostgreSQL refuses rollback if a schema contains NUL; never strip schema data.
    op.alter_column(
        "release_nodes",
        "schema",
        type_=postgresql.JSONB(),
        existing_type=sa.JSON(),
        postgresql_using="schema::jsonb",
    )
    op.alter_column(
        "release_candidates",
        "schemas",
        type_=postgresql.JSONB(),
        existing_type=sa.JSON(),
        postgresql_using="schemas::jsonb",
    )
