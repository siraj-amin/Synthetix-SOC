"""Database setup (SQLAlchemy 2.x). SQLite by default; PostgreSQL via SYNTHETIX_DATABASE_URL."""

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def _migrate(engine) -> None:
    """Tiny forward-only migrations for databases created by older versions."""
    columns = {c["name"] for c in inspect(engine).get_columns("alerts")}
    if "incident_id" not in columns:  # added in v0.2.0 (Incident Builder)
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN incident_id INTEGER REFERENCES incidents(id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_incident_id ON alerts (incident_id)"))


def make_session_factory(database_url: str) -> sessionmaker:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args, future=True)
    # Import models so their tables are registered before create_all.
    from app import models  # noqa: F401

    Base.metadata.create_all(engine)
    _migrate(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
