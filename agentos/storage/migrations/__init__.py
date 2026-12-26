"""Schema versioning and numbered migrations for AgentOS storage (5.5)."""

from agentos.storage.migrations.runner import (
    LATEST_VERSION,
    MIGRATIONS,
    MigrationError,
    MigrationPlan,
    MigrationResult,
    PendingMigrationsError,
    check_migrations,
    ensure_schema_initialized,
    has_existing_data,
    run_migrations,
)

__all__ = [
    "LATEST_VERSION",
    "MIGRATIONS",
    "MigrationError",
    "MigrationPlan",
    "MigrationResult",
    "PendingMigrationsError",
    "check_migrations",
    "ensure_schema_initialized",
    "has_existing_data",
    "run_migrations",
]
