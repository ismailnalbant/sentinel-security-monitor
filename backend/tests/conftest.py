import os
os.environ["DATABASE_URL"] = "sqlite:///./test_sentinel.db"
os.environ["JWT_SECRET"] = "test-only-secret-that-is-long-enough-for-tests"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "Test-Admin-Password-123!"
import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client
