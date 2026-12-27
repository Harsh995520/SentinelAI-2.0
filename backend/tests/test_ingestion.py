import io


def test_csv_upload_and_dedup(client, analyst_headers):
    csv_content = (
        "timestamp,source,event_type,severity,source_ip,username,hostname,action,status,message\n"
        "2026-12-27T08:00:00Z,ssh,ssh_login,medium,203.0.113.5,root,srv-1,login,failed,Failed login 1\n"
        "2026-12-27T08:01:00Z,ssh,ssh_login,medium,203.0.113.5,root,srv-1,login,failed,Failed login 2\n"
    ).encode("utf-8")

    res1 = client.post(
        "/api/v1/events/upload",
        headers=analyst_headers,
        files={"file": ("events.csv", io.BytesIO(csv_content), "text/csv")},
    )
    assert res1.status_code == 201
    assert res1.json()["ingested_count"] == 2

    res2 = client.post(
        "/api/v1/events/upload",
        headers=analyst_headers,
        files={"file": ("events.csv", io.BytesIO(csv_content), "text/csv")},
    )
    assert res2.status_code == 201
    assert res2.json()["duplicate_count"] == 2
    assert res2.json()["ingested_count"] == 0


def test_rejects_invalid_upload_extension(client, analyst_headers):
    res = client.post(
        "/api/v1/events/upload",
        headers=analyst_headers,
        files={"file": ("malware.exe", io.BytesIO(b"MZ"), "application/octet-stream")},
    )
    assert res.status_code == 400


def test_incident_crud_and_status_update(client, analyst_headers):
    create_res = client.post(
        "/api/v1/incidents",
        headers=analyst_headers,
        json={"title": "Test Escalation", "severity": "high", "source_ip": "198.51.100.1"},
    )
    assert create_res.status_code == 201
    inc_id = create_res.json()["id"]

    status_res = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=analyst_headers,
        json={"status": "contained", "note": "Blocked upstream"},
    )
    assert status_res.status_code == 200
    assert status_res.json()["status"] == "contained"

    detail = client.get(f"/api/v1/incidents/{inc_id}", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["incident_code"].startswith("INC-")
