def test_login_and_me(client):
    res = client.post("/api/v1/auth/login", json={"email": "analyst@test.local", "password": "AnalystPass123!"})
    assert res.status_code == 200
    data = res.json()
    assert data["token_type"] == "bearer"
    assert data["user"]["role"] == "analyst"

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@test.local"


def test_login_rejects_bad_password(client):
    res = client.post("/api/v1/auth/login", json={"email": "analyst@test.local", "password": "WrongPassword!"})
    assert res.status_code == 401


def test_register_and_duplicate_conflict(client):
    payload = {
        "email": "new.soc@test.local",
        "full_name": "New Analyst",
        "password": "StrongPassword123!",
        "role": "analyst",
    }
    res = client.post("/api/v1/auth/register", json=payload)
    assert res.status_code == 201
    dup = client.post("/api/v1/auth/register", json=payload)
    assert dup.status_code == 409


def test_protected_endpoint_requires_jwt(client):
    res = client.get("/api/v1/incidents")
    assert res.status_code == 401


def test_rbac_viewer_cannot_ingest(client, viewer_headers):
    res = client.post(
        "/api/v1/events/ingest",
        headers=viewer_headers,
        json={"event_type": "ssh_login", "message": "Attempted ingest by viewer"},
    )
    assert res.status_code == 403
