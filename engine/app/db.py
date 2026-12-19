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
    inc_columns = {c["name"] for c in inspect(engine).get_columns("incidents")}
    if "rule_counts" not in inc_columns:  # added in v0.2.2 (incremental incident updates)
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE incidents ADD COLUMN rule_counts JSON"))
    if "assessment" not in inc_columns:  # added in v0.3.0 (Investigation Agent)
        with engine.begin() as conn:
            for ddl in (
                "ALTER TABLE incidents ADD COLUMN assessment VARCHAR(32)",
                "ALTER TABLE incidents ADD COLUMN confidence INTEGER",
                "ALTER TABLE incidents ADD COLUMN analysis TEXT",
                "ALTER TABLE incidents ADD COLUMN recommended_actions JSON",
                "ALTER TABLE incidents ADD COLUMN investigated_at TIMESTAMP",
                "ALTER TABLE incidents ADD COLUMN llm_provider VARCHAR(64)",
                "ALTER TABLE incidents ADD COLUMN llm_model VARCHAR(128)",
            ):
                conn.execute(text(ddl))


def make_session_factory(database_url: str) -> sessionmaker:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args, future=True)
    # Import models so their tables are registered before create_all.
    from app import models  # noqa: F401

    Base.metadata.create_all(engine)
    _migrate(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
