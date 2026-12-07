"""Alembic's environment: the database is the one MYURL names."""
import os

from alembic import context
from sqlalchemy import create_engine

engine = create_engine(os.environ['MYURL'].partition('?')[0].replace('mysql://', 'mysql+pymysql://', 1))
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=None)
    with context.begin_transaction():
        context.run_migrations()
