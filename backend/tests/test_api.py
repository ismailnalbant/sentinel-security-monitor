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


def test_asset_and_incident_workflow(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    asset_response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "hostname": "lab-web-01",
            "ip_address": "192.0.2.10",
            "operating_system": "Linux",
            "asset_type": "server",
            "criticality": "high",
        },
    )
    assert asset_response.status_code == 201
    assert asset_response.json()["hostname"] == "lab-web-01"

    incident_response = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Synthetic authentication incident",
            "description": "Created by the API integration test.",
            "severity": "high",
        },
    )
    assert incident_response.status_code == 201
    incident_id = incident_response.json()["id"]

    update_response = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=headers,
        json={"status": "investigating", "assignee": "soc-analyst"},
    )
    assert update_response.status_code == 200
    assert update_response.json()["status"] == "investigating"


def test_audit_log_is_available_to_admin(client):
    access = token(client)
    response = client.get(
        "/api/v1/audit-logs",
        headers={"Authorization": f"Bearer {access}"},
    )
    assert response.status_code == 200
    assert any(item["action"] == "auth.login" for item in response.json())


def test_viewer_cannot_ingest_or_provision_users(client):
    admin_token = token(client)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    created = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "readonly@example.com",
            "password": "Viewer-Password-123!",
            "role": "viewer",
        },
    )
    assert created.status_code == 201

    viewer_login = client.post(
        "/api/v1/auth/login",
        json={"email": "readonly@example.com", "password": "Viewer-Password-123!"},
    )
    assert viewer_login.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

    ingest = client.post(
        "/api/v1/events/ingest",
        headers=viewer_headers,
        json={"event_type": "authentication_failure", "source_ip": "192.0.2.200"},
    )
    assert ingest.status_code == 403

    users = client.get("/api/v1/users", headers=viewer_headers)
    assert users.status_code == 403


def test_event_timestamps_are_normalized_to_utc(client):
    access = token(client)
    response = client.post(
        "/api/v1/events/ingest",
        headers={"Authorization": f"Bearer {access}"},
        json={
            "event_type": "system_event",
            "event_timestamp": "2026-11-30T12:00:00+03:00",
        },
    )
    assert response.status_code == 201
    assert response.json()["event_timestamp"] == "2026-11-30T09:00:00Z"


def test_duplicate_event_ingestion_is_idempotent(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    payload = {
        "event_type": "system_event",
        "source_ip": "192.0.2.120",
        "event_timestamp": "2026-11-30T12:00:00Z",
        "message": "same synthetic event",
    }
    first = client.post("/api/v1/events/ingest", headers=headers, json=payload)
    second = client.post("/api/v1/events/ingest", headers=headers, json=payload)
    assert first.status_code == second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    events = client.get("/api/v1/events", headers=headers).json()
    assert sum(item["message"] == "same synthetic event" for item in events) == 1


def test_asset_hostname_must_be_unique(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    payload = {"hostname": "unique-lab-host", "criticality": "high"}
    assert client.post("/api/v1/assets", headers=headers, json=payload).status_code == 201
    duplicate = client.post("/api/v1/assets", headers=headers, json=payload)
    assert duplicate.status_code == 409


def test_alert_status_change_is_audited(client):
    access = token(client)
    headers = {"Authorization": f"Bearer {access}"}
    for index in range(5):
        response = client.post(
            "/api/v1/events/ingest",
            headers=headers,
            json={
                "event_type": "authentication_failure",
                "source_ip": "203.0.113.50",
                "username": f"alert-user-{index}",
                "event_timestamp": f"2026-11-30T12:00:0{index}Z",
            },
        )
        assert response.status_code == 201
    alerts = client.get("/api/v1/alerts", headers=headers).json()
    alert = next(item for item in alerts if item["source_ip"] == "203.0.113.50")
    changed = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"status": "acknowledged"},
    )
    assert changed.status_code == 200
    assert changed.json()["status"] == "acknowledged"
    audit = client.get("/api/v1/audit-logs", headers=headers).json()
    assert any(item["action"] == "alert.status_changed" for item in audit)


def test_detection_rule_toggle_requires_admin(client):
    admin_headers = {"Authorization": f"Bearer {token(client)}"}
    rules = client.get("/api/v1/rules", headers=admin_headers).json()
    rule = next(item for item in rules if item["rule_key"] == "brute-force-001")
    changed = client.patch(
        f"/api/v1/rules/{rule['id']}?enabled=false",
        headers=admin_headers,
    )
    assert changed.status_code == 200
    assert changed.json()["enabled"] is False

    created = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": "analyst@example.com", "password": "Analyst-Password-123!", "role": "analyst"},
    )
    assert created.status_code == 201
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "Analyst-Password-123!"},
    )
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}
    forbidden = client.patch(
        f"/api/v1/rules/{rule['id']}?enabled=true",
        headers=analyst_headers,
    )
    assert forbidden.status_code == 403


def test_incident_rejects_unknown_alert_references(client):
    headers = {"Authorization": f"Bearer {token(client)}"}
    response = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Invalid reference test",
            "alert_ids": [999999],
        },
    )
    assert response.status_code == 422


def test_asset_update_validates_and_audits_changes(client):
    headers = {"Authorization": f"Bearer {token(client)}"}
    created = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "LAB-APP-01", "ip_address": "192.0.2.31"},
    )
    assert created.status_code == 201
    asset = created.json()
    assert asset["hostname"] == "lab-app-01"

    updated = client.patch(
        f"/api/v1/assets/{asset['id']}",
        headers=headers,
        json={"criticality": "critical", "owner": "SOC"},
    )
    assert updated.status_code == 200
    assert updated.json()["criticality"] == "critical"
    assert updated.json()["owner"] == "SOC"

    invalid_ip = client.patch(
        f"/api/v1/assets/{asset['id']}",
        headers=headers,
        json={"ip_address": "not-an-ip"},
    )
    assert invalid_ip.status_code == 422

    audit = client.get("/api/v1/audit-logs", headers=headers).json()
    assert any(item["action"] == "asset.updated" for item in audit)


def test_asset_creation_rejects_invalid_ip(client):
    headers = {"Authorization": f"Bearer {token(client)}"}
    response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "bad-ip-host", "ip_address": "invalid"},
    )
    assert response.status_code == 422
