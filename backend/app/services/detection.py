"""Deterministic threat detection engine for SentinelAI 2.0.

Implements 8 real, testable detection rules:
  RULE-BF-001: Brute-Force Login Attempts
  RULE-PS-002: Password Spraying
  RULE-FS-003: Failed Login Followed by Successful Login
  RULE-IP-004: Suspicious IP Activity
  RULE-PE-005: Privilege Escalation Indicators
  RULE-UA-006: Unusual Access Patterns
  RULE-AF-007: Repeated Authentication Failures (single account)
  RULE-SP-008: Suspicious Process Execution
"""
import hashlib
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session
from app.db.models import DetectionRuleConfig, Incident, SecurityEvent
from app.services.mitre import map_rule_and_events


DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "id": "RULE-BF-001",
        "name": "Brute-Force Login Attempts",
        "description": "Triggers when a single source IP records failed authentication attempts at or above threshold within the configured time window.",
        "enabled": True,
        "severity": "high",
        "threshold": 5,
        "window_minutes": 15,
        "mitre_techniques": ["T1110", "T1110.001"],
        "parameters": {},
    },
    {
        "id": "RULE-PS-002",
        "name": "Password Spraying",
        "description": "Triggers when a single source IP fails authentication across multiple distinct usernames within the configured time window.",
        "enabled": True,
        "severity": "high",
        "threshold": 4,
        "window_minutes": 30,
        "mitre_techniques": ["T1110.003", "T1110"],
        "parameters": {},
    },
    {
        "id": "RULE-FS-003",
        "name": "Failed Login Followed by Successful Login",
        "description": "Detects potential account compromise when repeated failed logins are followed by a successful login for the same user or source IP.",
        "enabled": True,
        "severity": "critical",
        "threshold": 3,
        "window_minutes": 30,
        "mitre_techniques": ["T1078", "T1110"],
        "parameters": {},
    },
    {
        "id": "RULE-IP-004",
        "name": "Suspicious IP Activity",
        "description": "Flags external IP addresses generating high-volume bursts, probing multiple endpoints/hosts, or matching flagged threat intelligence event markers.",
        "enabled": True,
        "severity": "medium",
        "threshold": 8,
        "window_minutes": 20,
        "mitre_techniques": ["T1046", "T1071"],
        "parameters": {"known_bad_prefixes": ["185.220.", "45.155.", "198.51.100.", "203.0.113.", "194.26."]},
    },
    {
        "id": "RULE-PE-005",
        "name": "Privilege Escalation Indicators",
        "description": "Detects sudo/admin group additions, IAM role elevations, privilege_escalation event types, or elevated token commands.",
        "enabled": True,
        "severity": "high",
        "threshold": 1,
        "window_minutes": 60,
        "mitre_techniques": ["T1548", "T1098"],
        "parameters": {},
    },
    {
        "id": "RULE-UA-006",
        "name": "Unusual Access Patterns",
        "description": "Identifies off-hours access (00:00–05:00 UTC), rapid multi-country logins for the same user, or bursts against sensitive resources.",
        "enabled": True,
        "severity": "medium",
        "threshold": 2,
        "window_minutes": 60,
        "mitre_techniques": ["T1078", "T1021"],
        "parameters": {"off_hours_start_utc": 0, "off_hours_end_utc": 5},
    },
    {
        "id": "RULE-AF-007",
        "name": "Repeated Authentication Failures",
        "description": "Detects sustained authentication failures targeting a single account across one or more source IP addresses.",
        "enabled": True,
        "severity": "medium",
        "threshold": 5,
        "window_minutes": 30,
        "mitre_techniques": ["T1110.001"],
        "parameters": {},
    },
    {
        "id": "RULE-SP-008",
        "name": "Suspicious Process Execution",
        "description": "Detects encoded PowerShell, reverse shells, living-off-the-land utilities, credential dumping tools, and suspicious process telemetry.",
        "enabled": True,
        "severity": "critical",
        "threshold": 1,
        "window_minutes": 60,
        "mitre_techniques": ["T1059", "T1059.001", "T1003"],
        "parameters": {},
    },
]


SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"powershell.*(-enc|-encodedcommand|frombase64string|downloadstring|iex\s)", re.I), "Encoded or download-cradle PowerShell execution"),
    (re.compile(r"(mimikatz|sekurlsa|procdump.*lsass|reg\s+save.*sam|/etc/shadow)", re.I), "OS credential dumping indicator"),
    (re.compile(r"(bash\s+-i|nc\s+-e|/dev/tcp/|python.*socket.*connect)", re.I), "Potential reverse shell command"),
    (re.compile(r"(certutil.*-urlcache|bitsadmin.*/transfer|mshta\s+http)", re.I), "Living-off-the-land binary (LOLBin) download"),
    (re.compile(r"(chmod\s+\+s\s+|crontab\s+-e|schtasks\s+/create)", re.I), "Privilege or persistence command indicator"),
    (re.compile(r"(whoami\s*/priv|net\s+localgroup\s+administrators|usermod\s+-ag\s+(sudo|wheel|root))", re.I), "Privilege enumeration or escalation command"),
]

PRIV_ESC_KEYWORDS = (
    "privilege_escalation",
    "priv_esc",
    "role_change",
    "admin_grant",
    "sudoers",
    "group_add",
    "iam_policy",
    "elevation",
)

AUTH_EVENT_KEYWORDS = ("login", "auth", "ssh", "rdp", "signin", "sign_in", "logon", "kerberos")
FAILURE_KEYWORDS = ("fail", "failed", "denied", "invalid", "error", "rejected", "unauthorized")
SUCCESS_KEYWORDS = ("success", "succeeded", "allowed", "accepted", "ok", "authenticated")
SENSITIVE_RESOURCE_KEYWORDS = ("/admin", "secret", "vault", "backup", "payroll", "shadow", "sudoers", "iam", "key", "database")


def ensure_default_rules(db: Session) -> Dict[str, DetectionRuleConfig]:
    existing = {r.id: r for r in db.query(DetectionRuleConfig).all()}
    created = False
    for rule_def in DEFAULT_RULES:
        if rule_def["id"] not in existing:
            obj = DetectionRuleConfig(**rule_def)
            db.add(obj)
            existing[obj.id] = obj
            created = True
    if created:
        db.commit()
    return existing


def _as_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_auth_event(ev: SecurityEvent) -> bool:
    hay = f"{ev.event_type} {ev.action or ''} {ev.message}".lower()
    return any(k in hay for k in AUTH_EVENT_KEYWORDS)


def _is_failed(ev: SecurityEvent) -> bool:
    hay = f"{ev.status or ''} {ev.action or ''} {ev.event_type}".lower()
    if any(k in hay for k in FAILURE_KEYWORDS):
        return True
    return "failed" in (ev.message or "").lower()


def _is_success(ev: SecurityEvent) -> bool:
    if _is_failed(ev):
        return False
    hay = f"{ev.status or ''} {ev.action or ''}".lower()
    if any(k in hay for k in SUCCESS_KEYWORDS):
        return True
    return "succeeded" in (ev.message or "").lower() or "successful" in (ev.message or "").lower()


def _is_external_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        # Note: RFC 5737 documentation ranges (TEST-NET-2/3) are treated as external for SOC demo/test realism
        if ip_str.startswith(("198.51.100.", "203.0.113.", "192.0.2.")):
            return True
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
    except ValueError:
        return False


def calculate_risk_score(
    severity: str,
    event_count: int,
    confidence: float,
    affected_user_count: int = 1,
    has_compromise_signal: bool = False,
    is_external_source: bool = False,
) -> Tuple[float, Dict[str, Any]]:
    """Transparent, deterministic 0–100 risk score with itemized breakdown."""
    severity_base = {"low": 22.0, "medium": 45.0, "high": 68.0, "critical": 84.0}.get(severity, 45.0)
    volume_bonus = min(10.0, max(0.0, (event_count - 1) * 1.1))
    breadth_bonus = min(8.0, max(0.0, (affected_user_count - 1) * 2.0))
    compromise_bonus = 8.0 if has_compromise_signal else 0.0
    external_bonus = 4.0 if is_external_source else 0.0
    raw = severity_base + volume_bonus + breadth_bonus + compromise_bonus + external_bonus
    weighted = round(min(100.0, max(5.0, raw * (0.7 + 0.3 * max(0.0, min(1.0, confidence))))), 1)
    breakdown = {
        "severity_base": severity_base,
        "volume_factor": round(volume_bonus, 1),
        "scope_breadth_factor": round(breadth_bonus, 1),
        "compromise_indicator_bonus": compromise_bonus,
        "external_source_bonus": external_bonus,
        "confidence_multiplier": round(0.7 + 0.3 * max(0.0, min(1.0, confidence)), 2),
        "final_score": weighted,
    }
    return weighted, breakdown


def classify_severity_from_score(score: float, fallback: str = "low") -> str:
    if score >= 82:
        return "critical"
    if score >= 62:
        return "high"
    if score >= 38:
        return "medium"
    return "low"


def _next_incident_code(db: Session) -> str:
    count = db.query(Incident).count() + 1
    while True:
        code = f"INC-{datetime.now(timezone.utc).year}-{count:04d}"
        if not db.query(Incident.id).filter(Incident.incident_code == code).first():
            return code
        count += 1


def _make_dedup_sig(rule_id: str, primary_key: str, bucket_date: str) -> str:
    raw = f"{rule_id}|{primary_key}|{bucket_date}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


def _events_in_window(events: List[SecurityEvent], window_minutes: int) -> List[SecurityEvent]:
    if not events:
        return []
    ordered = sorted(events, key=lambda e: _as_utc(e.timestamp))
    best_cluster: List[SecurityEvent] = []
    window = timedelta(minutes=window_minutes)
    left = 0
    for right in range(len(ordered)):
        while _as_utc(ordered[right].timestamp) - _as_utc(ordered[left].timestamp) > window:
            left += 1
        cluster = ordered[left : right + 1]
        if len(cluster) >= len(best_cluster):
            best_cluster = cluster
    return best_cluster


def _build_evidence(events: List[SecurityEvent], max_items: int = 12) -> List[Dict[str, Any]]:
    ordered = sorted(events, key=lambda e: _as_utc(e.timestamp))[:max_items]
    return [
        {
            "event_id": ev.id,
            "timestamp": _as_utc(ev.timestamp).isoformat(),
            "event_type": ev.event_type,
            "source_ip": ev.source_ip,
            "username": ev.username,
            "hostname": ev.hostname,
            "status": ev.status,
            "message": (ev.message or "")[:240],
        }
        for ev in ordered
    ]


def _upsert_incident(
    db: Session,
    rule: DetectionRuleConfig,
    primary_key: str,
    title: str,
    description: str,
    explanation: str,
    matched_events: List[SecurityEvent],
    source_ip: Optional[str],
    confidence: float,
    has_compromise_signal: bool = False,
) -> Tuple[Incident, bool]:
    ordered = sorted(matched_events, key=lambda e: _as_utc(e.timestamp))
    first_ts = _as_utc(ordered[0].timestamp)
    last_ts = _as_utc(ordered[-1].timestamp)
    bucket_date = first_ts.strftime("%Y-%m-%d")
    dedup_sig = _make_dedup_sig(rule.id, primary_key, bucket_date)

    affected_users = sorted({e.username for e in ordered if e.username})
    affected_hosts = sorted({e.hostname for e in ordered if e.hostname})
    cmd_lines = [e.command_line for e in ordered if e.command_line]

    risk_score, risk_breakdown = calculate_risk_score(
        severity=rule.severity,
        event_count=len(ordered),
        confidence=confidence,
        affected_user_count=max(1, len(affected_users)),
        has_compromise_signal=has_compromise_signal,
        is_external_source=_is_external_ip(source_ip),
    )
    severity = rule.severity
    if has_compromise_signal and severity in ("medium", "high"):
        severity = "critical" if risk_score >= 80 else "high"
    else:
        severity = classify_severity_from_score(risk_score, fallback=rule.severity)

    mitre_mappings = map_rule_and_events(rule.id, cmd_lines)
    evidence = _build_evidence(ordered)

    existing = db.query(Incident).filter(Incident.dedup_signature == dedup_sig).first()
    if existing:
        existing_ids = {e.id for e in existing.events}
        for ev in ordered:
            if ev.id not in existing_ids:
                ev.incident_id = existing.id
        all_users = sorted(set(existing.affected_users or []) | set(affected_users))
        all_hosts = sorted(set(existing.affected_hosts or []) | set(affected_hosts))
        existing.affected_users = all_users
        existing.affected_hosts = all_hosts
        existing.event_count = max(existing.event_count, len(ordered), len(existing_ids | {e.id for e in ordered}))
        existing.risk_score = max(existing.risk_score, risk_score)
        existing.risk_breakdown = risk_breakdown
        existing.evidence = evidence
        existing.mitre_mappings = mitre_mappings
        existing.last_seen_at = max(_as_utc(existing.last_seen_at), last_ts) if existing.last_seen_at else last_ts
        db.flush()
        return existing, False

    inc = Incident(
        incident_code=_next_incident_code(db),
        title=title,
        description=description,
        severity=severity,
        status="open",
        risk_score=risk_score,
        risk_breakdown=risk_breakdown,
        confidence=confidence,
        detection_rule_id=rule.id,
        detection_rule_name=rule.name,
        detection_explanation=explanation,
        source_ip=source_ip,
        affected_users=affected_users,
        affected_hosts=affected_hosts,
        evidence=evidence,
        mitre_mappings=mitre_mappings,
        dedup_signature=dedup_sig,
        event_count=len(ordered),
        first_seen_at=first_ts,
        last_seen_at=last_ts,
    )
    db.add(inc)
    db.flush()
    for ev in ordered:
        ev.incident_id = inc.id
    db.flush()
    return inc, True


def run_detection_engine(db: Session, events_scope: Optional[List[SecurityEvent]] = None) -> Dict[str, Any]:
    """Run all enabled deterministic detection rules against recent or scoped events."""
    rules = ensure_default_rules(db)

    if events_scope is not None and len(events_scope) > 0:
        # Include recent context events from same IPs/users so streaming correlation works
        ips = {e.source_ip for e in events_scope if e.source_ip}
        users = {e.username for e in events_scope if e.username}
        min_ts = min(_as_utc(e.timestamp) for e in events_scope) - timedelta(hours=2)
        max_ts = max(_as_utc(e.timestamp) for e in events_scope) + timedelta(hours=2)
        q = db.query(SecurityEvent).filter(SecurityEvent.timestamp >= min_ts, SecurityEvent.timestamp <= max_ts)
        events = q.all()
        if not events:
            events = list(events_scope)
    else:
        events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).all()

    created_ids: List[str] = []
    updated_ids: List[str] = []

    def record(inc: Incident, is_new: bool):
        if is_new:
            if inc.id not in created_ids:
                created_ids.append(inc.id)
        else:
            if inc.id not in updated_ids and inc.id not in created_ids:
                updated_ids.append(inc.id)

    # Index helpers
    by_ip: Dict[str, List[SecurityEvent]] = defaultdict(list)
    by_user: Dict[str, List[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_ip:
            by_ip[ev.source_ip].append(ev)
        if ev.username:
            by_user[ev.username].append(ev)

    # RULE-BF-001: Brute-force login attempts (same IP >= threshold failed logins in window)
    rule_bf = rules.get("RULE-BF-001")
    if rule_bf and rule_bf.enabled:
        for ip, ip_events in by_ip.items():
            failed_auth = [e for e in ip_events if _is_auth_event(e) and _is_failed(e)]
            cluster = _events_in_window(failed_auth, rule_bf.window_minutes)
            if len(cluster) >= rule_bf.threshold:
                users = sorted({e.username for e in cluster if e.username})
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_bf,
                    primary_key=f"ip:{ip}",
                    title=f"Brute-force login attempts from {ip}",
                    description=f"Detected {len(cluster)} failed authentication attempts from source IP {ip} within {rule_bf.window_minutes} minutes.",
                    explanation=f"Rule {rule_bf.id} triggered because {len(cluster)} failed auth events (threshold: {rule_bf.threshold}) originated from {ip} targeting {', '.join(users) or 'unknown accounts'}.",
                    matched_events=cluster,
                    source_ip=ip,
                    confidence=min(0.96, 0.72 + 0.03 * len(cluster)),
                )
                record(inc, is_new)

    # RULE-PS-002: Password spraying (same IP failing against >= threshold distinct usernames)
    rule_ps = rules.get("RULE-PS-002")
    if rule_ps and rule_ps.enabled:
        for ip, ip_events in by_ip.items():
            failed_auth = [e for e in ip_events if _is_auth_event(e) and _is_failed(e) and e.username]
            cluster = _events_in_window(failed_auth, rule_ps.window_minutes)
            distinct_users = sorted({e.username for e in cluster if e.username})
            if len(distinct_users) >= rule_ps.threshold:
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_ps,
                    primary_key=f"spray:{ip}",
                    title=f"Password spraying campaign from {ip}",
                    description=f"Source IP {ip} failed authentication across {len(distinct_users)} distinct user accounts within {rule_ps.window_minutes} minutes.",
                    explanation=f"Rule {rule_ps.id} triggered because {len(distinct_users)} unique accounts (threshold: {rule_ps.threshold}) were targeted from {ip}: {', '.join(distinct_users[:8])}.",
                    matched_events=cluster,
                    source_ip=ip,
                    confidence=min(0.95, 0.75 + 0.03 * len(distinct_users)),
                )
                record(inc, is_new)

    # RULE-FS-003: Failed login(s) followed by successful login
    rule_fs = rules.get("RULE-FS-003")
    if rule_fs and rule_fs.enabled:
        for ip, ip_events in by_ip.items():
            auth_ev = sorted([e for e in ip_events if _is_auth_event(e)], key=lambda e: _as_utc(e.timestamp))
            window = timedelta(minutes=rule_fs.window_minutes)
            for idx, ev in enumerate(auth_ev):
                if _is_success(ev):
                    prior_fails = [
                        p
                        for p in auth_ev[:idx]
                        if _is_failed(p)
                        and (_as_utc(ev.timestamp) - _as_utc(p.timestamp)) <= window
                        and (not ev.username or not p.username or p.username == ev.username)
                    ]
                    if len(prior_fails) >= rule_fs.threshold:
                        matched = prior_fails + [ev]
                        target = ev.username or "unknown"
                        inc, is_new = _upsert_incident(
                            db=db,
                            rule=rule_fs,
                            primary_key=f"fs:{ip}:{target}",
                            title=f"Successful login after {len(prior_fails)} failures ({target} from {ip})",
                            description=f"Account '{target}' authenticated successfully from {ip} after {len(prior_fails)} prior failed attempts within {rule_fs.window_minutes} minutes.",
                            explanation=f"Rule {rule_fs.id} correlates {len(prior_fails)} consecutive failures (threshold: {rule_fs.threshold}) followed immediately by an authenticated session from the same source IP {ip}.",
                            matched_events=matched,
                            source_ip=ip,
                            confidence=0.92,
                            has_compromise_signal=True,
                        )
                        record(inc, is_new)

    # RULE-IP-004: Suspicious external IP activity
    rule_ip = rules.get("RULE-IP-004")
    if rule_ip and rule_ip.enabled:
        bad_prefixes = tuple((rule_ip.parameters or {}).get("known_bad_prefixes", []))
        for ip, ip_events in by_ip.items():
            if not _is_external_ip(ip):
                continue
            cluster = _events_in_window(ip_events, rule_ip.window_minutes)
            is_flagged = any(ip.startswith(p) for p in bad_prefixes)
            multi_host = len({e.hostname for e in cluster if e.hostname}) >= 3
            if len(cluster) >= rule_ip.threshold or (is_flagged and len(cluster) >= 3) or multi_host:
                reasons = []
                if len(cluster) >= rule_ip.threshold:
                    reasons.append(f"{len(cluster)} events in {rule_ip.window_minutes}m (threshold: {rule_ip.threshold})")
                if is_flagged:
                    reasons.append("matched configured suspicious IP prefix watchlist")
                if multi_host:
                    reasons.append(f"touched {len({e.hostname for e in cluster if e.hostname})} distinct hosts")
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_ip,
                    primary_key=f"susp_ip:{ip}",
                    title=f"Suspicious external IP activity from {ip}",
                    description=f"External IP {ip} exhibited anomalous activity: {'; '.join(reasons)}.",
                    explanation=f"Rule {rule_ip.id} flagged external source {ip} because: {', '.join(reasons)}.",
                    matched_events=cluster,
                    source_ip=ip,
                    confidence=0.80 if is_flagged else 0.72,
                )
                record(inc, is_new)

    # RULE-PE-005: Privilege escalation indicators
    rule_pe = rules.get("RULE-PE-005")
    if rule_pe and rule_pe.enabled:
        pe_events = []
        for ev in events:
            hay = f"{ev.event_type} {ev.action or ''} {ev.message} {ev.command_line or ''}".lower()
            if any(k in hay for k in PRIV_ESC_KEYWORDS) or ("sudo" in hay and ("root" in hay or "nopasswd" in hay or "visudo" in hay)):
                pe_events.append(ev)
        grouped: Dict[str, List[SecurityEvent]] = defaultdict(list)
        for ev in pe_events:
            grouped[ev.username or ev.hostname or ev.source_ip or "unknown"].append(ev)
        for key, grp in grouped.items():
            if len(grp) >= rule_pe.threshold:
                ip = next((e.source_ip for e in grp if e.source_ip), None)
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_pe,
                    primary_key=f"pe:{key}",
                    title=f"Privilege escalation indicator involving {key}",
                    description=f"Detected {len(grp)} privilege elevation or role modification event(s) linked to {key}.",
                    explanation=f"Rule {rule_pe.id} matched elevated privilege keywords (sudoers, role change, admin grant, or privilege_escalation event type).",
                    matched_events=grp,
                    source_ip=ip,
                    confidence=0.86,
                    has_compromise_signal=True,
                )
                record(inc, is_new)

    # RULE-UA-006: Unusual access patterns (off-hours sensitive access or multi-geo switch)
    rule_ua = rules.get("RULE-UA-006")
    if rule_ua and rule_ua.enabled:
        params = rule_ua.parameters or {}
        start_h = int(params.get("off_hours_start_utc", 0))
        end_h = int(params.get("off_hours_end_utc", 5))
        for user, u_events in by_user.items():
            off_hours_sensitive = [
                e for e in u_events
                if start_h <= _as_utc(e.timestamp).hour < end_h
                and any(k in f"{e.resource or ''} {e.message}".lower() for k in SENSITIVE_RESOURCE_KEYWORDS)
            ]
            geos = sorted({e.geo_country for e in u_events if e.geo_country})
            cluster = _events_in_window(u_events, rule_ua.window_minutes)
            cluster_geos = sorted({e.geo_country for e in cluster if e.geo_country})

            if len(cluster_geos) >= 2:
                ip = next((e.source_ip for e in reversed(cluster) if e.source_ip), None)
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_ua,
                    primary_key=f"ua_geo:{user}",
                    title=f"Unusual multi-location access for {user} ({', '.join(cluster_geos)})",
                    description=f"User '{user}' appeared from {len(cluster_geos)} distinct countries ({', '.join(cluster_geos)}) within {rule_ua.window_minutes} minutes.",
                    explanation=f"Rule {rule_ua.id} detected rapid geographic switching for the same user identity across {', '.join(cluster_geos)}.",
                    matched_events=[e for e in cluster if e.geo_country],
                    source_ip=ip,
                    confidence=0.78,
                )
                record(inc, is_new)
            elif len(off_hours_sensitive) >= rule_ua.threshold:
                ip = next((e.source_ip for e in off_hours_sensitive if e.source_ip), None)
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_ua,
                    primary_key=f"ua_off:{user}",
                    title=f"Off-hours sensitive resource access by {user}",
                    description=f"User '{user}' accessed sensitive resources {len(off_hours_sensitive)} times between {start_h:02d}:00–{end_h:02d}:00 UTC.",
                    explanation=f"Rule {rule_ua.id} matched {len(off_hours_sensitive)} off-hours accesses (threshold: {rule_ua.threshold}) against sensitive endpoints.",
                    matched_events=off_hours_sensitive,
                    source_ip=ip,
                    confidence=0.74,
                )
                record(inc, is_new)

    # RULE-AF-007: Repeated authentication failures targeting a single account
    rule_af = rules.get("RULE-AF-007")
    if rule_af and rule_af.enabled:
        for user, u_events in by_user.items():
            failed_auth = [e for e in u_events if _is_auth_event(e) and _is_failed(e)]
            cluster = _events_in_window(failed_auth, rule_af.window_minutes)
            if len(cluster) >= rule_af.threshold:
                ips = sorted({e.source_ip for e in cluster if e.source_ip})
                # Avoid duplicate noisy ticket when single IP brute-force already covers it identically
                if len(ips) >= 2:
                    inc, is_new = _upsert_incident(
                        db=db,
                        rule=rule_af,
                        primary_key=f"af_user:{user}",
                        title=f"Distributed authentication failures targeting {user}",
                        description=f"Account '{user}' experienced {len(cluster)} failed login attempts across {len(ips)} source IPs within {rule_af.window_minutes} minutes.",
                        explanation=f"Rule {rule_af.id} identified {len(cluster)} auth failures (threshold: {rule_af.threshold}) targeting '{user}' from multiple IPs: {', '.join(ips[:6])}.",
                        matched_events=cluster,
                        source_ip=ips[0] if ips else None,
                        confidence=0.82,
                    )
                    record(inc, is_new)

    # RULE-SP-008: Suspicious process execution
    rule_sp = rules.get("RULE-SP-008")
    if rule_sp and rule_sp.enabled:
        matched_sp: Dict[str, List[SecurityEvent]] = defaultdict(list)
        reasons_map: Dict[str, set] = defaultdict(set)
        for ev in events:
            hay = f"{ev.process_name or ''} {ev.command_line or ''} {ev.message or ''}"
            is_proc_event = ev.event_type.lower() in ("process_execution", "process_create", "suspicious_process", "command_execution")
            for pattern, reason in SUSPICIOUS_CMD_PATTERNS:
                if pattern.search(hay):
                    key = ev.hostname or ev.username or ev.source_ip or "endpoint"
                    matched_sp[key].append(ev)
                    reasons_map[key].add(reason)
                    break
            else:
                if is_proc_event and ev.severity in ("high", "critical"):
                    key = ev.hostname or ev.username or ev.source_ip or "endpoint"
                    matched_sp[key].append(ev)
                    reasons_map[key].add("High-severity process execution telemetry")

        for key, grp in matched_sp.items():
            # deduplicate events in grp
            uniq = list({e.id: e for e in grp}.values())
            if len(uniq) >= rule_sp.threshold:
                ip = next((e.source_ip for e in uniq if e.source_ip), None)
                reason_str = "; ".join(sorted(reasons_map[key]))
                inc, is_new = _upsert_incident(
                    db=db,
                    rule=rule_sp,
                    primary_key=f"sp:{key}",
                    title=f"Suspicious process execution on {key}",
                    description=f"Detected {len(uniq)} suspicious command/process execution event(s) on {key}: {reason_str}.",
                    explanation=f"Rule {rule_sp.id} matched known malicious/LOLBin command patterns: {reason_str}.",
                    matched_events=uniq,
                    source_ip=ip,
                    confidence=0.90,
                    has_compromise_signal=True,
                )
                record(inc, is_new)

    db.commit()
    return {
        "incidents_created": len(created_ids),
        "incidents_updated": len(updated_ids),
        "incident_ids": created_ids + updated_ids,
    }
