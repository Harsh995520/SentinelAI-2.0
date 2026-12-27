"""Idempotent database seeding for SentinelAI 2.0 demo and development environments."""
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from sqlalchemy.orm import Session
from app.agents.graph import run_incident_investigation
from app.core.config import get_settings
from app.core.security import hash_password
from app.db.models import (
    Incident,
    InvestigationSession,
    KnowledgeDocument,
    Role,
    SecurityEvent,
    User,
)
from app.services.audit import write_audit_log
from app.services.detection import ensure_default_rules, run_detection_engine
from app.services.ingestion import ingest_events
from app.services.rag import ingest_knowledge_document

logger = logging.getLogger(__name__)


PLAYBOOKS_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "playbooks"


def seed_roles_and_users(db: Session) -> dict:
    settings = get_settings()
    role_defs = [
        ("admin", "Full SOC platform administration, rules, LLM settings, and approvals", {"all": True}),
        ("analyst", "Triage events, manage incidents, run AI investigations, approve/reject responses", {"investigate": True, "approve": True, "ingest": True}),
        ("viewer", "Read-only SOC visibility across dashboards, incidents, reports, and audit logs", {"read": True}),
    ]
    roles = {}
    for name, desc, perms in role_defs:
        role = db.query(Role).filter(Role.name == name).first()
        if not role:
            role = Role(name=name, description=desc, permissions=perms)
            db.add(role)
            db.flush()
        roles[name] = role
    db.commit()

    users_spec = [
        (settings.ADMIN_EMAIL, "Elena Vance (SOC Director)", settings.ADMIN_PASSWORD, "admin"),
        (settings.ANALYST_EMAIL, "Marcus Chen (Senior Analyst)", settings.ANALYST_PASSWORD, "analyst"),
        (settings.VIEWER_EMAIL, "Priya Nair (Security Auditor)", settings.VIEWER_PASSWORD, "viewer"),
    ]
    created_users = {}
    for email, name, pwd, rname in users_spec:
        u = db.query(User).filter(User.email == email.lower()).first()
        if not u:
            u = User(
                email=email.lower(),
                full_name=name,
                hashed_password=hash_password(pwd),
                role_id=roles[rname].id,
                is_active=True,
            )
            db.add(u)
            db.flush()
        created_users[rname] = u
    db.commit()
    return created_users


def seed_playbooks(db: Session, admin_user: User | None = None) -> int:
    if not PLAYBOOKS_DIR.exists():
        return 0
    count = 0
    for path in sorted(PLAYBOOKS_DIR.glob("*.md")):
        title = path.stem.replace("_", " ").title()
        content = path.read_bytes()
        ingest_knowledge_document(
            db=db,
            title=title,
            filename=path.name,
            content_bytes=content,
            category="playbook",
            uploaded_by=admin_user.id if admin_user else None,
        )
        count += 1
    return count


def build_realistic_sample_events() -> list[dict]:
    now = datetime.now(timezone.utc)
    events = []

    # 1. Brute-force followed by successful login (185.220.101.45 -> alice.morgan)
    for i in range(6):
        events.append({
            "timestamp": (now - timedelta(hours=3, minutes=40 - i * 2)).isoformat(),
            "source": "ssh-gateway",
            "event_type": "ssh_login",
            "severity": "medium",
            "source_ip": "185.220.101.45",
            "dest_ip": "10.0.1.12",
            "username": "alice.morgan",
            "hostname": "bastion-prod-01",
            "action": "login",
            "status": "failed",
            "geo_country": "DE",
            "message": f"Failed password for alice.morgan from 185.220.101.45 port {51200 + i} ssh2",
        })
    events.append({
        "timestamp": (now - timedelta(hours=3, minutes=27)).isoformat(),
        "source": "ssh-gateway",
        "event_type": "ssh_login",
        "severity": "high",
        "source_ip": "185.220.101.45",
        "dest_ip": "10.0.1.12",
        "username": "alice.morgan",
        "hostname": "bastion-prod-01",
        "action": "login",
        "status": "success",
        "geo_country": "DE",
        "message": "Accepted password for alice.morgan from 185.220.101.45 port 51215 ssh2",
    })

    # 2. Password spraying campaign (45.155.205.89 targeting 6 distinct accounts)
    for idx, user in enumerate(["david.kim", "sarah.patel", "svc_deploy", "finance_ops", "j.williams", "root_backup"]):
        events.append({
            "timestamp": (now - timedelta(hours=8, minutes=50 - idx * 3)).isoformat(),
            "source": "okta-idp",
            "event_type": "sso_login",
            "severity": "medium",
            "source_ip": "45.155.205.89",
            "dest_ip": "10.0.0.5",
            "username": user,
            "hostname": "sso.corp.local",
            "action": "authenticate",
            "status": "failed",
            "geo_country": "NL",
            "message": f"INVALID_CREDENTIALS for {user} via OAuth2 password grant",
        })

    # 3. Suspicious PowerShell & credential dumping on workstation-fin-09
    events.append({
        "timestamp": (now - timedelta(hours=2, minutes=15)).isoformat(),
        "source": "crowdstrike-edr",
        "event_type": "process_execution",
        "severity": "critical",
        "source_ip": "10.20.4.19",
        "username": "alice.morgan",
        "hostname": "ws-fin-09",
        "action": "process_create",
        "status": "alert",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe -NoP -NonI -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcA",
        "message": "Encoded PowerShell execution spawned by winword.exe on ws-fin-09",
    })
    events.append({
        "timestamp": (now - timedelta(hours=2, minutes=10)).isoformat(),
        "source": "crowdstrike-edr",
        "event_type": "process_execution",
        "severity": "critical",
        "source_ip": "10.20.4.19",
        "username": "alice.morgan",
        "hostname": "ws-fin-09",
        "action": "process_create",
        "status": "alert",
        "process_name": "procdump.exe",
        "command_line": "procdump.exe -ma lsass.exe C:\\Windows\\Temp\\lsass.dmp",
        "message": "Potential LSASS credential memory dump detected on ws-fin-09",
    })

    # 4. Privilege escalation on app-srv-03
    events.append({
        "timestamp": (now - timedelta(days=1, hours=5)).isoformat(),
        "source": "linux-auditd",
        "event_type": "privilege_escalation",
        "severity": "high",
        "source_ip": "10.0.4.22",
        "username": "svc_deploy",
        "hostname": "app-srv-03",
        "action": "group_add",
        "status": "success",
        "command_line": "usermod -aG sudo svc_deploy && visudo NOPASSWD",
        "message": "Privilege escalation: svc_deploy added to sudo group with NOPASSWD",
    })

    # 5. Multi-geo unusual access for executive user
    events.append({
        "timestamp": (now - timedelta(days=1, hours=11, minutes=20)).isoformat(),
        "source": "okta-idp",
        "event_type": "sso_login",
        "severity": "low",
        "source_ip": "72.14.201.18",
        "username": "r.thompson",
        "hostname": "sso.corp.local",
        "action": "login",
        "status": "success",
        "geo_country": "US",
        "resource": "/admin/billing",
        "message": "SSO login succeeded for r.thompson from New York, US",
    })
    events.append({
        "timestamp": (now - timedelta(days=1, hours=11, minutes=2)).isoformat(),
        "source": "okta-idp",
        "event_type": "sso_login",
        "severity": "high",
        "source_ip": "194.26.135.77",
        "username": "r.thompson",
        "hostname": "sso.corp.local",
        "action": "login",
        "status": "success",
        "geo_country": "RO",
        "resource": "/vault/secrets",
        "message": "SSO login succeeded for r.thompson from Bucharest, RO 18 minutes after US login",
    })

    # 6. External reconnaissance / suspicious IP touching multiple hosts
    for idx, host in enumerate(["api-gw-01", "web-prod-02", "db-proxy-01", "vpn-edge-01", "api-gw-01", "web-prod-02"]):
        events.append({
            "timestamp": (now - timedelta(days=2, hours=4, minutes=30 - idx * 2)).isoformat(),
            "source": "waf-edge",
            "event_type": "http_probe",
            "severity": "medium",
            "source_ip": "198.51.100.42",
            "dest_ip": f"10.0.2.{10 + idx}",
            "hostname": host,
            "action": "probe",
            "status": "denied",
            "geo_country": "CN",
            "resource": "/.env" if idx % 2 == 0 else "/admin/config",
            "message": f"Blocked suspicious scan request from 198.51.100.42 to {host}",
        })

    # 7. Distributed auth failures targeting single account across multiple IPs
    for idx, ip in enumerate(["91.121.45.10", "103.85.24.19", "177.54.12.8", "185.220.102.7", "45.155.204.3"]):
        events.append({
            "timestamp": (now - timedelta(days=3, hours=2, minutes=20 - idx * 2)).isoformat(),
            "source": "vpn-gateway",
            "event_type": "vpn_login",
            "severity": "medium",
            "source_ip": ip,
            "username": "cfo.account",
            "hostname": "vpn-edge-01",
            "action": "login",
            "status": "failed",
            "message": f"VPN authentication failed for cfo.account from {ip}",
        })

    # 8. Routine benign telemetry for realistic event explorer volume
    for idx in range(10):
        events.append({
            "timestamp": (now - timedelta(hours=idx + 1, minutes=12)).isoformat(),
            "source": "okta-idp",
            "event_type": "sso_login",
            "severity": "low",
            "source_ip": f"10.10.1.{20 + idx}",
            "username": f"employee{idx + 1}@corp.local",
            "hostname": "sso.corp.local",
            "action": "login",
            "status": "success",
            "geo_country": "US",
            "resource": "/dashboard",
            "message": "Routine internal SSO authentication succeeded",
        })

    return events


def run_seed(db: Session) -> None:
    settings = get_settings()
    users = seed_roles_and_users(db)
    ensure_default_rules(db)

    if not settings.SEED_DEMO_DATA:
        return

    admin = users.get("admin")
    if db.query(KnowledgeDocument).count() == 0:
        seed_playbooks(db, admin_user=admin)

    if db.query(SecurityEvent).count() == 0:
        sample_events = build_realistic_sample_events()
        result = ingest_events(
            db=db,
            raw_items=sample_events,
            ingested_by=admin.id if admin else None,
            default_source="seed_dataset",
            run_detection=True,
        )
        write_audit_log(
            db,
            action="system.seed_demo_data",
            resource_type="system",
            actor_email="system",
            actor_role="system",
            details=result,
        )

    # Pre-run one deterministic investigation on the highest-risk incident so UI showcases full trace
    if db.query(InvestigationSession).count() == 0:
        top_inc = db.query(Incident).order_by(Incident.risk_score.desc()).first()
        if top_inc:
            run_incident_investigation(
                db=db,
                incident=top_inc,
                triggered_by=admin.id if admin else None,
                prefer_llm=False,
                top_k_rag=3,
            )
            write_audit_log(
                db,
                action="investigation.seed_baseline",
                resource_type="incident",
                resource_id=top_inc.id,
                actor_email="system",
                actor_role="system",
                details={"incident_code": top_inc.incident_code, "execution_mode": "deterministic_fallback"},
            )
    logger.info("Database initialization and seeding complete.")
