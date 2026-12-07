"""Create the initial campus lost and found schema."""
from alembic import op
from app.main import Base

revision='0001_initial'
down_revision=None
branch_labels=None
depends_on=None

def upgrade():
    bind=op.get_bind()
    # Keep the initial revision frozen so later revisions can introduce tables.
    initial_tables=[Base.metadata.tables[name] for name in ('users','auth_otps','items','claims','audit_logs')]
    Base.metadata.create_all(bind=bind,tables=initial_tables)

def downgrade():
    bind=op.get_bind()
    initial_tables=[Base.metadata.tables[name] for name in ('users','auth_otps','items','claims','audit_logs')]
    Base.metadata.drop_all(bind=bind,tables=initial_tables)
