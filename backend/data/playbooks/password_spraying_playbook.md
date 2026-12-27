# Password Spraying Response Playbook

## Scope
Covers distributed low-and-slow credential guessing where a single source IP fails authentication across many distinct usernames (`RULE-PS-002` — MITRE ATT&CK `T1110.003`).

## Indicators & Validation
- Four or more distinct usernames failing authentication from one IP inside a 30-minute window.
- Consistent request cadence or identical client headers across attempts.
- Absence of normal user behavior (e.g., direct API POST to `/auth/login` without loading SPA assets).

## Containment Recommendations (Human Approval Required)
- Block or challenge the offending IP/ASN via WAF bot management or CAPTCHA policy.
- Temporarily monitor or enforce step-up MFA on targeted accounts rather than mass-locking the organization.
- Notify Identity Engineering to audit legacy authentication protocols (Basic Auth, SMTP Auth, POP/IMAP) that bypass MFA.

## Recovery & Hardening
- Cross-check successful logins from the spraying IP across all cloud/SSO apps.
- Deploy banned-password lists matching common seasonal or company-specific strings.
- Require FIDO2 / phishing-resistant MFA for privileged and external-facing accounts.
