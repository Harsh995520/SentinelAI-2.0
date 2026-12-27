"""Shared pytest fixtures for SentinelAI 2.0 backend tests."""
import os
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure isolated test environment BEFORE importing app modules
os.environ["SEED_DEMO_DATA"] = "false"
os.environ["LLM_API_KEY"] = ""
os.environ["LLM_MODEL"] = ""
os.environ["EMBEDDING_BACKEND"] = "tfidf_local"

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.base import Base, get_db
from app.db.models import Role, User
from app.main import create_app
from app.services.detection import ensure_default_rules


@pytest.fixture()
def test_db(tmp_path):
    db_file = tmp_path / "test_sentinel.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        # Seed minimal roles & users for tests
        admin_role = Role(name="admin", description="Admin")
        analyst_role = Role(name="analyst", description="Analyst")
        viewer_role = Role(name="viewer", description="Viewer")
        db.add_all([admin_role, analyst_role, viewer_role])
        db.flush()

        db.add_all(
            [
                User(
                    email="admin@test.local",
                    full_name="Test Admin",
                    hashed_password=hash_password("AdminPass123!"),
                    role_id=admin_role.id,
                    is_active=True,
                ),
                User(
                    email="analyst@test.local",
                    full_name="Test Analyst",
                    hashed_password=hash_password("AnalystPass123!"),
                    role_id=analyst_role.id,
                    is_active=True,
                ),
                User(
                    email="viewer@test.local",
                    full_name="Test Viewer",
                    hashed_password=hash_password("ViewerPass123!"),
                    role_id=viewer_role.id,
                    is_active=True,
                ),
            ]
        )
        db.commit()
        ensure_default_rules(db)
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def client(test_db):
    get_settings.cache_clear()
    app = create_app()

    def _override_get_db():
        try:
            yield test_db
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as tc:
        yield tc


def _get_token(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


@pytest.fixture()
def analyst_headers(client):
    token = _get_token(client, "analyst@test.local", "AnalystPass123!")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def viewer_headers(client):
    token = _get_token(client, "viewer@test.local", "ViewerPass123!")
    return {"Authorization": f"Bearer {token}"}
