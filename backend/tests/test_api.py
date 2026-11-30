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


def test_password_spraying_requires_distinct_accounts(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    source_ip = "198.51.100.77"
    for index in range(5):
        response = client.post(
            "/api/v1/events/ingest",
            headers=headers,
            json={
                "event_type": "authentication_failure",
                "source_ip": source_ip,
                "username": f"spray-user-{index}",
                "severity": "medium",
                "source": "test",
                "message": "Synthetic failed login",
            },
        )
        assert response.status_code == 201

    alerts = client.get("/api/v1/alerts", headers=headers).json()
    assert any(
        alert["title"] == "Password Spraying" and alert["source_ip"] == source_ip
        for alert in alerts
    )


def test_repeated_failures_for_one_account_are_not_password_spraying(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    source_ip = "198.51.100.78"
    for _ in range(5):
        response = client.post(
            "/api/v1/events/ingest",
            headers=headers,
            json={
                "event_type": "authentication_failure",
                "source_ip": source_ip,
                "username": "single-target-account",
                "severity": "medium",
                "source": "test",
                "message": "Synthetic failed login",
            },
        )
        assert response.status_code == 201

    alerts = client.get("/api/v1/alerts", headers=headers).json()
    assert not any(
        alert["title"] == "Password Spraying" and alert["source_ip"] == source_ip
        for alert in alerts
    )


def test_invalid_source_ip_is_rejected(client):
    access = token(client)
    response = client.post(
        "/api/v1/events/ingest",
        headers={"Authorization": f"Bearer {access}"},
        json={"event_type": "authentication_failure", "source_ip": "not-an-ip"},
    )
    assert response.status_code == 422


def test_naive_event_timestamp_is_rejected(client):
    access = token(client)
    response = client.post(
        "/api/v1/events/ingest",
        headers={"Authorization": f"Bearer {access}"},
        json={
            "event_type": "authentication_failure",
            "source_ip": "192.0.2.100",
            "event_timestamp": "2026-11-30T12:00:00",
        },
    )
    assert response.status_code == 422
