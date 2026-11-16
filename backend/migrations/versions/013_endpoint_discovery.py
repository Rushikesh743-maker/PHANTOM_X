"""013_endpoint_discovery

Revision ID: 013_endpoint_discovery
Revises: 012_application_profiling
Create Date: 2026-11-13 16:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from app.models.base import GUID

# revision identifiers, used by Alembic.
revision: str = '013_endpoint_discovery'
down_revision: Union[str, None] = '012_application_profiling'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --------------------------------------------------------------------------
    # 1. Add new columns to discovered_endpoints (nullable initially for safe backfill)
    # --------------------------------------------------------------------------
    with op.batch_alter_table('discovered_endpoints') as batch_op:
        batch_op.add_column(
            sa.Column('organization_id', GUID(), nullable=True)
        )
        batch_op.add_column(
            sa.Column('environment_id', GUID(), nullable=True)
        )
        batch_op.add_column(
            sa.Column('normalized_path', sa.String(length=500), nullable=True)
        )
        batch_op.add_column(
            sa.Column('discovery_source', sa.String(length=50), nullable=False, server_default='MANUAL')
        )
        batch_op.add_column(
            sa.Column('discovery_status', sa.String(length=50), nullable=False, server_default='ACTIVE')
        )
        batch_op.add_column(
            sa.Column('request_schema', sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )
        batch_op.add_column(
            sa.Column('response_schema', sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )
        batch_op.add_column(
            sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('confidence_score', sa.Float(), nullable=False, server_default='1.0')
        )

    # --------------------------------------------------------------------------
    # 2. Backfill existing records: organization_id, normalized_path, deduplication
    # --------------------------------------------------------------------------
    bind = op.get_bind()

    # Backfill organization_id from associated application
    bind.execute(sa.text("""
        UPDATE discovered_endpoints
        SET organization_id = (
            SELECT applications.organization_id
            FROM applications
            WHERE applications.id = discovered_endpoints.application_id
        )
        WHERE organization_id IS NULL
    """))

    # Backfill normalized_path and safely reconcile duplicate canonical keys without deleting records
    rows = bind.execute(sa.text(
        "SELECT id, application_id, method, path, normalized_path FROM discovered_endpoints"
    )).fetchall()

    if rows:
        seen_keys = set()
        for row in rows:
            r_id, app_id, method, path, curr_norm = row[0], row[1], row[2], row[3], row[4]
            # Conservative normalization
            base_norm = (curr_norm or path or "/").strip()
            if not base_norm.startswith("/"):
                base_norm = "/" + base_norm
            base_norm = base_norm.split("?")[0]
            if len(base_norm) > 1 and base_norm.endswith("/"):
                base_norm = base_norm.rstrip("/")

            key = (str(app_id), str(method), base_norm)
            if key not in seen_keys:
                seen_keys.add(key)
                final_norm = base_norm
            else:
                # Disambiguate duplicate canonical key to preserve all records and FK references
                short_id = str(r_id).replace("-", "")[:8]
                final_norm = f"{base_norm}#dup-{short_id}"
                if len(final_norm) > 500:
                    final_norm = final_norm[:500]

            bind.execute(
                sa.text("UPDATE discovered_endpoints SET normalized_path = :norm WHERE id = :id"),
                {"norm": final_norm, "id": r_id}
            )

    # --------------------------------------------------------------------------
    # 3. Apply constraints, foreign keys, and indexes on discovered_endpoints
    # --------------------------------------------------------------------------
    with op.batch_alter_table('discovered_endpoints') as batch_op:
        batch_op.alter_column('organization_id', nullable=False)
        batch_op.alter_column('normalized_path', nullable=False)
        batch_op.create_foreign_key(
            'fk_discovered_endpoints_org', 'organizations', ['organization_id'], ['id'], ondelete='CASCADE'
        )
        batch_op.create_foreign_key(
            'fk_discovered_endpoints_env', 'application_environments', ['environment_id'], ['id'], ondelete='SET NULL'
        )
        batch_op.create_index('ix_discovered_endpoints_org', ['organization_id'], unique=False)
        batch_op.create_index('ix_discovered_endpoints_env', ['environment_id'], unique=False)
        batch_op.create_index('ix_discovered_endpoints_norm_path', ['normalized_path'], unique=False)
        batch_op.create_index('ix_discovered_endpoints_status', ['discovery_status'], unique=False)
        batch_op.create_unique_constraint(
            'uq_endpoint_app_method_normpath', ['application_id', 'method', 'normalized_path']
        )

    # --------------------------------------------------------------------------
    # 4. Create api_specifications table & indexes
    # --------------------------------------------------------------------------
    op.create_table(
        'api_specifications',
        sa.Column('id', GUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('organization_id', GUID(), nullable=False),
        sa.Column('application_id', GUID(), nullable=False),
        sa.Column('spec_type', sa.String(length=50), nullable=False),
        sa.Column('version', sa.String(length=50), nullable=True),
        sa.Column('title', sa.String(length=255), nullable=True),
        sa.Column('raw_spec', sa.JSON(), nullable=False),
        sa.Column('source_url', sa.String(length=1000), nullable=True),
        sa.Column('checksum_sha256', sa.String(length=64), nullable=False),
        sa.Column('endpoints_count', sa.Integer(), nullable=False, server_default='0'),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['application_id'], ['applications.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_api_specs_org', 'api_specifications', ['organization_id'], unique=False)
    op.create_index('ix_api_specs_app', 'api_specifications', ['application_id'], unique=False)
    op.create_index('ix_api_specs_checksum', 'api_specifications', ['checksum_sha256'], unique=False)


def downgrade() -> None:
    # 1. Drop api_specifications table and indexes
    op.drop_index('ix_api_specs_checksum', table_name='api_specifications')
    op.drop_index('ix_api_specs_app', table_name='api_specifications')
    op.drop_index('ix_api_specs_org', table_name='api_specifications')
    op.drop_table('api_specifications')

    # 2. Revert discovered_endpoints schema changes preserving existing records
    with op.batch_alter_table('discovered_endpoints') as batch_op:
        batch_op.drop_constraint('uq_endpoint_app_method_normpath', type_='unique')
        batch_op.drop_index('ix_discovered_endpoints_status')
        batch_op.drop_index('ix_discovered_endpoints_norm_path')
        batch_op.drop_index('ix_discovered_endpoints_env')
        batch_op.drop_index('ix_discovered_endpoints_org')
        batch_op.drop_column('confidence_score')
        batch_op.drop_column('last_seen_at')
        batch_op.drop_column('response_schema')
        batch_op.drop_column('request_schema')
        batch_op.drop_column('discovery_status')
        batch_op.drop_column('discovery_source')
        batch_op.drop_column('normalized_path')
        batch_op.drop_column('environment_id')
        batch_op.drop_column('organization_id')

