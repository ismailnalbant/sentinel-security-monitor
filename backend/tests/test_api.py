def token(client):
    response = client.post("/api/v1/auth/login", json={"email":"admin@sentinel.local","password":"Test-Admin-Password-123!"})
    assert response.status_code == 200
    return response.json()["access_token"]

def test_health(client):
    assert client.get("/api/v1/health").json()["status"] == "ok"

def test_auth_and_me(client):
    access = token(client)
    response = client.get("/api/v1/auth/me", headers={"Authorization":f"Bearer {access}"})
    assert response.status_code == 200
    assert response.json()["role"] == "admin"

def test_reject_unauthenticated_ingestion(client):
    response = client.post("/api/v1/events/ingest", json={"event_type":"authentication_failure"})
    assert response.status_code == 401

def test_event_ingestion_and_bruteforce_detection(client):
    access = token(client)
    headers = {"Authorization":f"Bearer {access}"}
    for i in range(5):
        response = client.post("/api/v1/events/ingest", headers=headers, json={"event_type":"authentication_failure","source_ip":"192.0.2.45","username":f"user{i}","severity":"medium","source":"test","message":"Failed login"})
        assert response.status_code == 201
    alerts = client.get("/api/v1/alerts", headers=headers)
    assert alerts.status_code == 200
    assert any(a["title"] == "Repeated Failed Logins" for a in alerts.json())

def test_invalid_severity(client):
    access = token(client)
    response = client.post("/api/v1/events/ingest", headers={"Authorization":f"Bearer {access}"}, json={"event_type":"test_event","severity":"supercritical"})
    assert response.status_code == 422
