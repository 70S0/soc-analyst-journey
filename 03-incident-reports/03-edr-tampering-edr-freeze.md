# Incident Report #3: EDR Tampering via EDR-Freeze (`SOC344`)

> Source: LetsDefend alert `SOC344` (EventID 322), evidence reviewed from the alert details panel. Analysis done by me; I did not run the full investigation environment.

## 1. Summary
A known EDR-disabling tool (`EDR-Freeze_1.0.exe`) was executed on `WS-Prod-02` right after a suspected RDP brute-force and PowerShell reconnaissance. The action was **Allowed** (not blocked). **Verdict: True Positive, High severity.**

- **MITRE ATT&CK:** T1078 (Valid Accounts), T1059.001 (PowerShell), T1055 (Process Injection), T1562.001 (Impair Defenses), T1489 (Service Stop)

## 2. Key Evidence
| Field | Value |
|---|---|
| Host / IP | `WS-Prod-02` / `172.16.20[.]69` |
| Process | `EDR-Freeze_1.0.exe` |
| Path | `C:\Users\LetsDefend\Downloads\` (user-writable folder, not a program directory) |
| Parent process | `powershell.exe` |
| Command line | `EDR-Freeze_1.0.exe 6080 10000` |
| Device action | Allowed |
| SHA256 | `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb814829f68579cd85f7` (flagged malicious on VirusTotal) |

## 3. Attack Timeline (reconstructed)
1. Repeated failed logons (Event `4625`): RDP brute force.
2. Successful logon (Event `4624`, Logon Type 10 = RDP): attacker has valid credentials.
3. PowerShell reconnaissance commands.
4. Attacker downloads and runs `EDR-Freeze_1.0.exe` from `Downloads`.
5. Tool suspends the security agent's process (arguments: target PID `6080`, freeze duration `10000` ms), leaving a blind window for further actions.

## 4. Why It Is Dangerous
EDR-Freeze does not kill the EDR (which would raise a tamper alert); it **suspends** the process temporarily so the host looks healthy while detection is blind. Anything the attacker runs during that window may go unseen.

## 5. Response Actions
1. **Contain:** isolate `WS-Prod-02` from the network immediately.
2. **Verify EDR health:** confirm the agent process (PID `6080` at that time) is running again and re-check telemetry gaps in the freeze window.
3. **Credentials:** reset the compromised account, revoke sessions, and check where else it was used.
4. **Hunt:** search other hosts for the SHA256, the filename, and RDP logons from the same source IP.
5. **Harden:** block RDP exposure to the internet, enforce MFA/lockout policy, enable EDR tamper protection.

## 6. Detection Ideas
- Sysmon Event ID 1: process name `EDR-Freeze*` or the known hash.
- Alert when a security-agent process enters a suspended state.
- Correlate many `4625` followed by `4624` (Type 10) from the same source.
