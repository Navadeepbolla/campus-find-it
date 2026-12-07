"""Invalidate access JWTs immediately after a password change."""
from alembic import op
import sqlalchemy as sa

revision='0003_session_version'
down_revision='0002_refresh_sessions'
branch_labels=None
depends_on=None

def upgrade():
    columns={c['name'] for c in sa.inspect(op.get_bind()).get_columns('users')}
    if 'session_version' not in columns:
        op.add_column('users',sa.Column('session_version',sa.Integer(),nullable=False,server_default='0'))

def downgrade():
    columns={c['name'] for c in sa.inspect(op.get_bind()).get_columns('users')}
    if 'session_version' in columns:
        op.drop_column('users','session_version')
