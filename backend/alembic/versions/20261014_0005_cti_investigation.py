"""Preserve source-bound CTI investigation stages, coverage, IOCs and synthesis."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20261014_0005"
down_revision = "20260824_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # This is a startup-managed table: a fresh deployment creates it (with
    # investigation) after the migration gate. Existing deployments need the
    # column added here before the new application starts.
    if not sa.inspect(op.get_bind()).has_table("analysis_results"):
        return
    op.add_column("analysis_results", sa.Column(
        "investigation", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb"),
    ))


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("analysis_results"):
        op.drop_column("analysis_results", "investigation")
