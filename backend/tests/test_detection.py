from datetime import datetime, timedelta, timezone
from app.services.detection import calculate_risk_score, classify_severity_from_score, run_detection_engine
from app.services.ingestion import ingest_events
from app.db.models import Incident


def test_risk_scoring_and_severity():
    low_score, low_bd = calculate_risk_score("low", event_count=1, confidence=0.7)
    crit_score, crit_bd = calculate_risk_score(
        "critical", event_count=8, confidence=0.95, affected_user_count=3, has_compromise_signal=True, is_external_source=True
    )
    assert low_score < crit_score
    assert crit_score <= 100.0
    assert "severity_base" in low_bd and "final_score" in crit_bd
    assert classify_severity_from_score(crit_score) == "critical"
    assert classify_severity_from_score(20.0) == "low"


def test_detects_brute_force_and_failed_then_success(test_db):
    base = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)
    batch = []
    for i in range(5):
        batch.append(
            {
                "timestamp": (base + timedelta(minutes=i)).isoformat(),
                "source": "ssh",
                "event_type": "ssh_login",
                "severity": "medium",
                "source_ip": "203.0.113.10",
                "username": "alice",
                "hostname": "bastion-1",
                "action": "login",
                "status": "failed",
                "message": "Failed password",
            }
        )
    batch.append(
        {
            "timestamp": (base + timedelta(minutes=6)).isoformat(),
            "source": "ssh",
            "event_type": "ssh_login",
            "severity": "high",
            "source_ip": "203.0.113.10",
            "username": "alice",
            "hostname": "bastion-1",
            "action": "login",
            "status": "success",
            "message": "Accepted password",
        }
    )

    res = ingest_events(test_db, batch, run_detection=True)
    assert res["ingested_count"] == 6
    rule_ids = {i.detection_rule_id for i in test_db.query(Incident).all()}
    assert "RULE-BF-001" in rule_ids
    assert "RULE-FS-003" in rule_ids


def test_detects_password_spraying(test_db):
    base = datetime(2026, 12, 27, 11, 0, tzinfo=timezone.utc)
    batch = [
        {
            "timestamp": (base + timedelta(minutes=i)).isoformat(),
            "source": "okta",
            "event_type": "sso_login",
            "severity": "medium",
            "source_ip": "198.51.100.77",
            "username": f"user{i}",
            "action": "login",
            "status": "failed",
            "message": f"Login failed for user{i}",
        }
        for i in range(4)
    ]
    ingest_events(test_db, batch, run_detection=True)
    rule_ids = {i.detection_rule_id for i in test_db.query(Incident).all()}
    assert "RULE-PS-002" in rule_ids


def test_detects_privilege_escalation_and_suspicious_process(test_db):
    base = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    batch = [
        {
            "timestamp": base.isoformat(),
            "source": "linux-auditd",
            "event_type": "privilege_escalation",
            "severity": "high",
            "username": "svc_app",
            "hostname": "srv-01",
            "command_line": "usermod -aG sudo svc_app",
            "status": "success",
            "message": "User svc_app added to sudo group",
        },
        {
            "timestamp": (base + timedelta(minutes=2)).isoformat(),
            "source": "edr",
            "event_type": "process_execution",
            "severity": "critical",
            "username": "bob",
            "hostname": "ws-02",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
            "status": "alert",
            "message": "Encoded PowerShell detected",
        },
    ]
    ingest_events(test_db, batch, run_detection=True)
    rule_ids = {i.detection_rule_id for i in test_db.query(Incident).all()}
    assert "RULE-PE-005" in rule_ids
    assert "RULE-SP-008" in rule_ids


def test_deduplication_prevents_duplicate_incidents(test_db):
    base = datetime(2026, 12, 27, 13, 0, tzinfo=timezone.utc)
    batch = [
        {
            "timestamp": (base + timedelta(minutes=i)).isoformat(),
            "source": "ssh",
            "event_type": "ssh_login",
            "source_ip": "198.51.100.99",
            "username": "root",
            "status": "failed",
            "message": "Failed password",
        }
        for i in range(6)
    ]
    ingest_events(test_db, batch, run_detection=True)
    count_first = test_db.query(Incident).count()
    run_detection_engine(test_db)
    count_second = test_db.query(Incident).count()
    assert count_first == count_second
