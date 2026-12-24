"""Distinguish explicit engine rescans from historical static checks."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261224_0013"
down_revision: str | None = "20261220_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("release_candidates", sa.Column("rescan_channel", sa.String(16), nullable=True))
    op.create_check_constraint(
        "ck_release_candidates_rescan_channel",
        "release_candidates",
        "rescan_channel IS NULL OR "
        "(kind = 'rescan' AND rescan_channel = 'stable' AND scan_engine IS NOT NULL)",
    )
    op.execute(
        "CREATE TRIGGER release_candidates_rescan_channel_is_immutable "
        "BEFORE UPDATE OF rescan_channel ON release_candidates FOR EACH ROW "
        "WHEN (NEW.rescan_channel IS DISTINCT FROM OLD.rescan_channel) "
        "EXECUTE FUNCTION reject_immutable_catalog_update()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER release_candidates_rescan_channel_is_immutable ON release_candidates")
    op.drop_constraint("ck_release_candidates_rescan_channel", "release_candidates", type_="check")
    op.drop_column("release_candidates", "rescan_channel")
