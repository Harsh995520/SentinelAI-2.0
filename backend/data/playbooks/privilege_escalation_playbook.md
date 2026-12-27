# Privilege Escalation & IAM Abuse Playbook

## Scope
Covers `RULE-PE-005` events involving sudoers edits, admin group additions, role elevation, or unauthorized IAM policy changes — MITRE ATT&CK `T1548`, `T1098`, `T1068`.

## Investigation Steps
1. Correlate the privilege change event with change-management (ITSM) approval tickets.
2. Identify both the acting principal (`actor`) and the target account/group whose permissions increased.
3. Review the preceding 60 minutes of authentication and command telemetry for the acting account.
4. Check whether elevated permissions were subsequently used to access sensitive systems, vaults, or secrets.

## Containment Recommendations (Human Approval Required)
- Suspend the newly granted privileged role or revert group membership pending verification.
- Revoke temporary STS/OAuth/sudo tokens associated with the session.
- If occurring on an endpoint, propose EDR network isolation to prevent lateral spread.

## Post-Incident Actions
- Rotate secrets and service-account credentials accessible to the escalated role.
- Enforce just-in-time (JIT) privileged access management with dual-approval workflows.
- Alert SOC immediately on future modifications to `/etc/sudoers`, Domain Admins, or IAM `AdministratorAccess`.
