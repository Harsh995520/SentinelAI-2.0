# Brute-Force & Credential Access Incident Response Playbook

## Scope
Applies to incidents triggered by `RULE-BF-001` (Brute-Force Login Attempts), `RULE-AF-007` (Repeated Authentication Failures), and `RULE-FS-003` (Failed Login Followed by Successful Login) — MITRE ATT&CK `T1110`, `T1110.001`, `T1078`.

## Immediate Triage
1. Validate whether the source IP belongs to a known corporate egress, NAT gateway, vulnerability scanner, or CI/CD runner.
2. Check if any failed attempt sequence transitioned into a successful login (`status=success`).
3. Verify MFA challenge results and device posture for the targeted user account(s).
4. Inspect geolocation changes or anomalous User-Agent strings across the session timeline.

## Containment Recommendations (Human Approval Required)
- Propose a temporary 24-hour perimeter WAF/firewall block rule against confirmed abusive external source IPs.
- Enable or tighten rate limiting on SSH, VPN, and SSO authentication endpoints.
- For confirmed post-failure successful logins (`RULE-FS-003`), revoke active session tokens, force password reset, and trigger MFA re-enrollment.

## Eradication & Recovery
- Search logs across the past 7 days for the same source IP and affected usernames to detect lateral movement.
- Review newly created API tokens, SSH keys, or OAuth grants associated with targeted identities.
- Audit password policy strength and ensure lockout thresholds balance security and availability.

## Forensic Preservation
Preserve raw IdP logs, SSH auth logs, reverse-proxy access logs, and firewall drop records in immutable storage prior to blocking or resetting state.
