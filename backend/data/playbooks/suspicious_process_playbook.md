# Suspicious Process Execution & Endpoint Containment Playbook

## Scope
Applies to `RULE-SP-008` alerts involving encoded PowerShell (`-enc`), credential dumping utilities (Mimikatz, procdump on LSASS, `/etc/shadow` reads), reverse shells, or LOLBins (`certutil`, `bitsadmin`, `mshta`) — MITRE ATT&CK `T1059`, `T1059.001`, `T1059.003`, `T1059.004`, `T1003`.

## Triage Checklist
1. Decode any Base64 or obfuscated script arguments in an isolated sandbox (never execute on analyst workstation).
2. Inspect parent process lineage (e.g., `winword.exe -> powershell.exe` or `nginx -> /bin/sh`).
3. Verify file hashes, digital signatures, and persistence mechanisms (scheduled tasks, cron jobs, run keys).
4. Check outbound network connections initiated by the process or host within ±15 minutes.

## Containment Recommendations (Human Approval Required)
- Network-isolate the affected endpoint via EDR while retaining remote forensic access.
- Terminate confirmed malicious processes only after capturing memory/command-line evidence.
- Block identified C2 domains or external IPs at the perimeter proxy and firewall.
- Rotate credentials for every account that logged into the compromised host.

## Recovery
- Re-image hosts exhibiting credential dumping or root-level persistence.
- Enable PowerShell Script Block Logging (Event ID 4104) and Constrained Language Mode across endpoints.
