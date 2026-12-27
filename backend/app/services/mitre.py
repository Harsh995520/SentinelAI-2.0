"""Verified local MITRE ATT&CK Enterprise reference catalog.

Every technique ID mapped by SentinelAI is strictly validated against this catalog
so the Threat Intelligence Agent can never invent or hallucinate technique identifiers.
"""
from typing import Dict, List, Optional


MITRE_TACTICS: List[Dict[str, str]] = [
    {"id": "TA0001", "name": "Initial Access", "short_name": "initial-access"},
    {"id": "TA0002", "name": "Execution", "short_name": "execution"},
    {"id": "TA0003", "name": "Persistence", "short_name": "persistence"},
    {"id": "TA0004", "name": "Privilege Escalation", "short_name": "privilege-escalation"},
    {"id": "TA0005", "name": "Defense Evasion", "short_name": "defense-evasion"},
    {"id": "TA0006", "name": "Credential Access", "short_name": "credential-access"},
    {"id": "TA0007", "name": "Discovery", "short_name": "discovery"},
    {"id": "TA0008", "name": "Lateral Movement", "short_name": "lateral-movement"},
    {"id": "TA0010", "name": "Exfiltration", "short_name": "exfiltration"},
    {"id": "TA0011", "name": "Command and Control", "short_name": "command-and-control"},
    {"id": "TA0040", "name": "Impact", "short_name": "impact"},
]


MITRE_TECHNIQUES: Dict[str, Dict] = {
    "T1110": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.",
        "detection_guidance": "Monitor authentication logs for high-frequency failed login attempts from a single IP or targeting a single account.",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "platforms": ["Windows", "Linux", "macOS", "Identity Provider"],
    },
    "T1110.001": {
        "technique_id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries with no prior knowledge of legitimate credentials may guess passwords to attempt access to accounts.",
        "detection_guidance": "Alert on repeated authentication failures against the same username within a short time window.",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
        "platforms": ["Windows", "Linux", "macOS", "Identity Provider"],
    },
    "T1110.003": {
        "technique_id": "T1110.003",
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may use a single or small list of commonly used passwords against many different accounts to avoid account lockouts.",
        "detection_guidance": "Correlate failed logins across many distinct usernames originating from the same source IP or subnet.",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
        "platforms": ["Windows", "Linux", "Identity Provider", "SaaS"],
    },
    "T1078": {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "detection_guidance": "Monitor successful logins preceded by failures, unusual source IPs, impossible travel, or off-hours administrative access.",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "platforms": ["Windows", "Linux", "macOS", "Cloud", "Identity Provider"],
    },
    "T1078.002": {
        "technique_id": "T1078.002",
        "name": "Domain Accounts",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may obtain and abuse credentials of a domain account to gain access and escalate privileges across domain-joined systems.",
        "detection_guidance": "Audit domain authentication bursts and unexpected lateral logins using service or privileged domain accounts.",
        "url": "https://attack.mitre.org/techniques/T1078/002/",
        "platforms": ["Windows", "Active Directory"],
    },
    "T1548": {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may circumvent mechanisms designed to control elevated privileges to gain higher-level permissions (e.g., sudo abuse or UAC bypass).",
        "detection_guidance": "Monitor sudoers modifications, unusual sudo executions, and UAC bypass telemetry.",
        "url": "https://attack.mitre.org/techniques/T1548/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    "T1068": {
        "technique_id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Adversaries may exploit software vulnerabilities to elevate privileges on a compromised host.",
        "detection_guidance": "Track unexpected root/SYSTEM process spawns and kernel/privilege escalation alert sources.",
        "url": "https://attack.mitre.org/techniques/T1068/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    "T1098": {
        "technique_id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Adversaries may manipulate accounts to maintain or elevate access, such as adding users to privileged groups or modifying IAM roles.",
        "detection_guidance": "Alert on admin group membership changes, role assignments, and API key creation.",
        "url": "https://attack.mitre.org/techniques/T1098/",
        "platforms": ["Windows", "Linux", "Cloud", "Identity Provider"],
    },
    "T1059": {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
        "detection_guidance": "Inspect command-line telemetry for obfuscated flags, download-and-execute patterns, or unexpected parent processes.",
        "url": "https://attack.mitre.org/techniques/T1059/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    "T1059.001": {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution, including encoded commands (-enc / -EncodedCommand).",
        "detection_guidance": "Enable PowerShell script block logging and alert on base64-encoded arguments or download cradles.",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "platforms": ["Windows"],
    },
    "T1059.003": {
        "technique_id": "T1059.003",
        "name": "Windows Command Shell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may abuse cmd.exe to execute commands, chained utilities, or living-off-the-land binaries.",
        "detection_guidance": "Audit cmd.exe spawned from web/office processes or combined with certutil, bitsadmin, or whoami.",
        "url": "https://attack.mitre.org/techniques/T1059/003/",
        "platforms": ["Windows"],
    },
    "T1059.004": {
        "technique_id": "T1059.004",
        "name": "Unix Shell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Adversaries may abuse Unix shell commands and scripts (bash, sh) to execute payloads or establish reverse shells.",
        "detection_guidance": "Detect /dev/tcp redirects, nc -e, curl|sh, and base64 pipe executions in shell audit logs.",
        "url": "https://attack.mitre.org/techniques/T1059/004/",
        "platforms": ["Linux", "macOS"],
    },
    "T1003": {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Adversaries may attempt to dump credentials from operating system stores such as LSASS, SAM, or /etc/shadow.",
        "detection_guidance": "Alert on mimikatz, procdump targeting lsass, reg save SAM, or unauthorized reads of /etc/shadow.",
        "url": "https://attack.mitre.org/techniques/T1003/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    "T1046": {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts via port scanning or probing.",
        "detection_guidance": "Alert on a single source IP touching many destination ports or endpoints in a short window.",
        "url": "https://attack.mitre.org/techniques/T1046/",
        "platforms": ["Windows", "Linux", "macOS", "Network"],
    },
    "T1021": {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "description": "Adversaries may use valid accounts to log into remote services such as SSH, RDP, or WinRM.",
        "detection_guidance": "Monitor remote login spikes across multiple hosts from an unexpected IP or account.",
        "url": "https://attack.mitre.org/techniques/T1021/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    "T1071": {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate using OSI application layer protocols (HTTP/S, DNS) to blend in with normal traffic.",
        "detection_guidance": "Monitor high-frequency beaconing or connections to known malicious external IPs.",
        "url": "https://attack.mitre.org/techniques/T1071/",
        "platforms": ["Windows", "Linux", "macOS", "Network"],
    },
    "T1190": {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or program.",
        "detection_guidance": "Correlate anomalous external IP requests with backend errors, authentication bypasses, or unexpected shell spawns.",
        "url": "https://attack.mitre.org/techniques/T1190/",
        "platforms": ["Linux", "Windows", "Cloud", "Network"],
    },
    "T1053": {
        "technique_id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Adversaries may abuse task scheduling functionality (cron, schtasks) to facilitate persistence or execution.",
        "detection_guidance": "Audit creation or modification of cron jobs and Windows scheduled tasks.",
        "url": "https://attack.mitre.org/techniques/T1053/",
        "platforms": ["Windows", "Linux", "macOS"],
    },
}


RULE_TO_MITRE_MAP: Dict[str, List[tuple]] = {
    "RULE-BF-001": [
        ("T1110", "High-frequency failed logins from a single source IP indicate brute-force credential guessing.", "high"),
        ("T1110.001", "Repeated password guesses against target accounts observed.", "medium"),
    ],
    "RULE-PS-002": [
        ("T1110.003", "Single source IP attempted authentication across multiple distinct usernames (password spraying).", "high"),
        ("T1110", "General credential access brute-force tactic observed.", "medium"),
    ],
    "RULE-FS-003": [
        ("T1078", "Successful login immediately following multiple authentication failures suggests potential credential compromise.", "high"),
        ("T1110", "Preceding failed authentication burst indicates brute-force prelude.", "high"),
    ],
    "RULE-IP-004": [
        ("T1046", "High-volume or multi-target activity from a single external IP resembles reconnaissance or probing.", "medium"),
        ("T1071", "Suspicious external IP traffic may reflect automated scanning or command-and-control checks.", "low"),
    ],
    "RULE-PE-005": [
        ("T1548", "Privilege elevation event or sudo/admin abuse indicator detected.", "high"),
        ("T1098", "Potential account or role manipulation to maintain elevated privileges.", "medium"),
    ],
    "RULE-UA-006": [
        ("T1078", "Unusual access pattern (off-hours, rapid geo shift, or sensitive resource spike) using valid credentials.", "medium"),
        ("T1021", "Abnormal remote access pattern across resources or locations.", "low"),
    ],
    "RULE-AF-007": [
        ("T1110.001", "Repeated authentication failures targeting the same account indicate focused password guessing.", "high"),
    ],
    "RULE-SP-008": [
        ("T1059", "Suspicious command or script interpreter execution detected.", "high"),
        ("T1059.001", "Potential encoded or obfuscated PowerShell invocation.", "medium"),
        ("T1003", "Command pattern may reference credential dumping utilities if matched in telemetry.", "medium"),
    ],
}


def get_technique(technique_id: str) -> Optional[Dict]:
    return MITRE_TECHNIQUES.get(technique_id.upper().strip())


def list_all_techniques() -> List[Dict]:
    return list(MITRE_TECHNIQUES.values())


def validate_and_enrich_mappings(candidates: List[Dict]) -> List[Dict]:
    """Keep ONLY technique IDs that exist in the verified local catalog."""
    validated: List[Dict] = []
    seen = set()
    for item in candidates:
        tid = str(item.get("technique_id", "")).upper().strip()
        if not tid or tid in seen:
            continue
        catalog_entry = MITRE_TECHNIQUES.get(tid)
        if not catalog_entry:
            # Never invent or pass through unknown technique IDs
            continue
        seen.add(tid)
        validated.append(
            {
                "technique_id": catalog_entry["technique_id"],
                "name": catalog_entry["name"],
                "tactic": catalog_entry["tactic"],
                "tactic_id": catalog_entry["tactic_id"],
                "description": catalog_entry["description"],
                "url": catalog_entry["url"],
                "reason": str(item.get("reason", ""))[:400] or f"Mapped to {catalog_entry['name']}.",
                "confidence": item.get("confidence", "medium"),
                "verified_in_catalog": True,
            }
        )
    return validated


def map_rule_and_events(rule_id: Optional[str], command_lines: List[str] | None = None) -> List[Dict]:
    candidates: List[Dict] = []
    if rule_id and rule_id in RULE_TO_MITRE_MAP:
        for tid, reason, conf in RULE_TO_MITRE_MAP[rule_id]:
            candidates.append({"technique_id": tid, "reason": reason, "confidence": conf})

    joined = " ".join(command_lines or []).lower()
    if any(k in joined for k in ("powershell", "-enc", "encodedcommand", "iex ")):
        candidates.append({"technique_id": "T1059.001", "reason": "Command line contains PowerShell / encoded execution indicators.", "confidence": "high"})
    if any(k in joined for k in ("cmd.exe", "certutil", "bitsadmin")):
        candidates.append({"technique_id": "T1059.003", "reason": "Command line contains Windows command shell / LOLBin indicators.", "confidence": "high"})
    if any(k in joined for k in ("/bin/sh", "bash -i", "nc -e", "curl ", "/dev/tcp")):
        candidates.append({"technique_id": "T1059.004", "reason": "Command line contains Unix shell execution indicators.", "confidence": "high"})
    if any(k in joined for k in ("mimikatz", "lsass", "procdump", "/etc/shadow", "sam ")):
        candidates.append({"technique_id": "T1003", "reason": "Command line matches OS credential dumping indicators.", "confidence": "high"})
    if any(k in joined for k in ("crontab", "schtasks")):
        candidates.append({"technique_id": "T1053", "reason": "Command line matches scheduled task persistence indicators.", "confidence": "medium"})

    # Drop generic T1059.001/T1003 if not supported on non-matching SP rule
    if rule_id == "RULE-SP-008" and joined:
        filtered = []
        for c in candidates:
            if c["technique_id"] == "T1059.001" and not any(k in joined for k in ("powershell", "-enc", "encodedcommand", "iex ")):
                continue
            if c["technique_id"] == "T1003" and not any(k in joined for k in ("mimikatz", "lsass", "procdump", "/etc/shadow", "sam ")):
                continue
            filtered.append(c)
        candidates = filtered

    return validate_and_enrich_mappings(candidates)
