"""Add hashed, revocable rotating refresh sessions."""
from alembic import op
import sqlalchemy as sa

revision='0002_refresh_sessions'
down_revision='0001_initial'
branch_labels=None
depends_on=None

def upgrade():
    op.create_table(
        'refresh_sessions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('token_digest', sa.String(length=64), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(), nullable=True),
        sa.Column('replaced_by_id', sa.Integer(), sa.ForeignKey('refresh_sessions.id'), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_refresh_sessions_user_id','refresh_sessions',['user_id'])
    op.create_index('ix_refresh_sessions_token_digest','refresh_sessions',['token_digest'],unique=True)
    op.create_index('ix_refresh_sessions_expires_at','refresh_sessions',['expires_at'])

def downgrade():
    op.drop_index('ix_refresh_sessions_expires_at',table_name='refresh_sessions')
    op.drop_index('ix_refresh_sessions_token_digest',table_name='refresh_sessions')
    op.drop_index('ix_refresh_sessions_user_id',table_name='refresh_sessions')
    op.drop_table('refresh_sessions')
