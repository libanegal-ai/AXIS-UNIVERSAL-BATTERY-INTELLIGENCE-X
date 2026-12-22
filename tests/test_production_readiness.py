from types import SimpleNamespace

from app.services.production_readiness import production_blockers


def _settings(**overrides):
    values = {
        "ENVIRONMENT": "production",
        "AXIS_REDIS_URL": "rediss://axis:secret@redis.example:6380/0",
        "AXIS_MFA_ENCRYPTION_KEY": "m" * 48,
        "AXIS_RIGHTS_SIGNING_KEY": "s" * 48,
        "AXIS_TENANT_DATABASE_URL": "postgresql+psycopg://axis:secret@db/axis",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_non_production_environment_has_no_production_gate_blockers():
    assert production_blockers(_settings(ENVIRONMENT="development")) == []


def test_production_readiness_never_passes_while_sqlite_pilot_stores_remain():
    blockers = production_blockers(_settings())
    assert any("SQLite pilot infrastructure" in item for item in blockers)
    assert any("email verification" in item for item in blockers)
    assert any("independent security" in item for item in blockers)


def test_production_requires_tls_redis_and_postgresql():
    blockers = production_blockers(
        _settings(AXIS_REDIS_URL="redis://localhost:6379/0", AXIS_TENANT_DATABASE_URL="sqlite:///axis.db")
    )
    assert any("TLS" in item for item in blockers)
    assert any("PostgreSQL" in item for item in blockers)


def test_production_requires_long_secrets():
    blockers = production_blockers(
        _settings(AXIS_MFA_ENCRYPTION_KEY="short", AXIS_RIGHTS_SIGNING_KEY="")
    )
    assert any("MFA encryption key" in item for item in blockers)
    assert any("rights signing key" in item for item in blockers)
