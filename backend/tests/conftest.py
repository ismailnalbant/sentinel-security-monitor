import os

os.environ["DATABASE_URL"] = "sqlite:///./test_sentinel.db"
os.environ["JWT_SECRET"] = "test-only-secret-that-is-long-enough-for-tests"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "Test-Admin-Password-123!"
os.environ["ENVIRONMENT"] = "test"

import pytest
from fastapi.testclient import TestClient

from app.db.session import Base, engine
from app.main import app


@pytest.fixture
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as test_client:
        yield test_client
    Base.metadata.drop_all(bind=engine)
