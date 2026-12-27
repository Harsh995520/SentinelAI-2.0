# Unusual Access Patterns & External IP Reconnaissance Playbook

## Scope
Covers `RULE-UA-006` (off-hours sensitive resource access, rapid multi-country switching) and `RULE-IP-004` (suspicious external IP bursts and scanning) — MITRE ATT&CK `T1078`, `T1021`, `T1046`, `T1071`.

## Validation Procedure
1. Check whether the user is traveling, using a corporate VPN split-tunnel, or running approved automation.
2. Compare source IP ASN and reputation against internal threat intelligence feeds.
3. Review accessed endpoints (e.g., `/admin`, `/vault`, `/payroll`, backups) for unexpected volume or HTTP errors.

## Containment Recommendations (Human Approval Required)
- Request out-of-band confirmation from the account owner via verified phone or corporate chat channel.
- Trigger step-up MFA challenge and revoke idle refresh tokens.
- Apply temporary rate-limiting or geo-fencing rules for high-risk external IP blocks.

## Evidence & Closure
Document analyst rationale clearly before resolving or marking as false positive (e.g., approved travel or authorized pentest window).
