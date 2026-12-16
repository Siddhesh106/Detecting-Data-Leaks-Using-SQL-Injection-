"""Phase 1 tests: config validation, query registry, and app factory."""

from pathlib import Path
import pytest
from app import create_app
from app.config import Config
from app.queries import QUERIES, get_query


def test_app_health():
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})
    client = app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_all_queries_parameterized():
    """Every query must be non-empty and must not contain f-string/format markers."""
    assert len(QUERIES) >= 10
    for qid, stmt in QUERIES.items():
        assert qid.startswith("Q_")
        assert "{" not in stmt and "}" not in stmt
        assert get_query(qid) == stmt


def test_unknown_query_id_raises():
    with pytest.raises(KeyError):
        get_query("Q_NON_EXISTENT")


def test_config_rejects_same_aes_and_hmac_key(monkeypatch):
    same_key = "ab" * 32
    monkeypatch.setenv("AES_KEY_HEX", same_key)
    monkeypatch.setenv("CAPABILITY_HMAC_KEY_HEX", same_key)
    assert len(Config.get_aes_key()) == 32
    with pytest.raises(ValueError, match="separate"):
        Config.get_hmac_key()


def test_schema_and_seed_files_exist():
    root = Path(__file__).resolve().parent.parent
    schema = (root / "sql" / "schema.sql").read_text(encoding="utf-8")
    seed = (root / "sql" / "seed.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS users" in schema
    assert "CREATE TABLE IF NOT EXISTS products" in schema
    assert "CREATE TABLE IF NOT EXISTS used_nonces" in schema
    assert "CREATE TABLE IF NOT EXISTS security_events" in schema
    assert "CREATE TABLE IF NOT EXISTS security_alerts" in schema
    assert "CANARY-INTERNAL-RECORD-991" in seed
