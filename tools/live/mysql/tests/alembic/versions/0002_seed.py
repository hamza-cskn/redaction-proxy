"""seed"""
from alembic import op

revision = '0002'
down_revision = '0001'


def upgrade():
    op.execute("insert into live_accounts (name) values ('migrated')")


def downgrade():
    op.execute("delete from live_accounts where name = 'migrated'")
