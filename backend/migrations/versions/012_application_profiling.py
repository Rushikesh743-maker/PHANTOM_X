"""012_application_profiling

Revision ID: 012_application_profiling
Revises: 011_role_resource_mapping
Create Date: 2026-11-13 14:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '012_application_profiling'
down_revision: Union[str, None] = '011_role_resource_mapping'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('applications') as batch_op:
        batch_op.add_column(
            sa.Column('app_type', sa.String(length=50), nullable=False, server_default='WEB_APP')
        )
        batch_op.add_column(
            sa.Column('profiling_status', sa.String(length=50), nullable=False, server_default='UNPROFILED')
        )
        batch_op.add_column(
            sa.Column('discovery_ready', sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(
            sa.Column('is_archived', sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(
            sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('app_metadata', sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )
        batch_op.create_index(
            'ix_applications_profiling_status', ['profiling_status'], unique=False
        )
        batch_op.create_index(
            'ix_applications_is_archived', ['is_archived'], unique=False
        )
        batch_op.create_index(
            'ix_applications_org_status', ['organization_id', 'is_archived'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('applications') as batch_op:
        batch_op.drop_index('ix_applications_org_status')
        batch_op.drop_index('ix_applications_is_archived')
        batch_op.drop_index('ix_applications_profiling_status')
        batch_op.drop_column('app_metadata')
        batch_op.drop_column('archived_at')
        batch_op.drop_column('is_archived')
        batch_op.drop_column('discovery_ready')
        batch_op.drop_column('profiling_status')
        batch_op.drop_column('app_type')

