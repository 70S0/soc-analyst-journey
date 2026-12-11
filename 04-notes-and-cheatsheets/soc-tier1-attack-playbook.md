# SOC Tier 1 Attack Detection & Triage Playbook

Quick-reference guide to the 7 most common enterprise attack patterns, their SIEM/Sysmon log signatures, MITRE ATT&CK mappings, and Tier 1 response actions.

| # | Attack Pattern | MITRE ID | Key Log / Telemetry Signature | Tier 1 First Action |
|---|---|---|---|---|
| 1 | **LSASS Credential Dumping** | `T1003.001` | Sysmon `Event 10` (`TargetImage: lsass.exe`, `GrantedAccess: 0x1010/0x1410`) from non-AV binary | Isolate host, Critical Escalation to L2, force password resets |
| 2 | **Registry Run Key Persistence** | `T1547.001` | Sysmon `Event 13` modifying `CurrentVersion\Run` pointing to `Temp`/`Public`/`AppData` | Isolate host, escalate with binary path & registry key |
| 3 | **Lateral Movement (PsExec / SMB)** | `T1021.002` | `Event 4624` (`LogonType 3`) + `Event 7045` (`Service: PSEXESVC`) from non-IT host | Verify IT Change Ticket; if unauthorized, isolate workstation & Critical Escalate before isolating critical servers (e.g., DC) |
| 4 | **LOLBin File Download (`certutil`)** | `T1105` | Sysmon `Event 1`: `certutil.exe -urlcache -split -f http://...` | Isolate host, block malicious IP/URL, check if dropped binary executed |
| 5 | **DNS Tunneling / Exfiltration** | `T1071.004` | Sysmon `Event 22` / DNS logs: high volume of long high-entropy subdomains (`TXT`/`NULL`) to one external domain | Isolate host, DNS block/sinkhole domain, escalate to L2 |
| 6 | **Ransomware Shadow Copy Deletion** | `T1490` | Sysmon `Event 1` / `4688`: `vssadmin.exe delete shadows /all /quiet` | **Emergency Critical:** Isolate host immediately + urgent call/escalation to L2/IR |
| 7 | **Web Shell / RCE** | `T1505.003` | Web log `200 OK` on `/uploads/*.aspx?cmd=` + Sysmon `Event 1`: `w3wp.exe` spawning `cmd.exe`/`powershell.exe`/`certutil.exe` | Block attacker IP at WAF/Firewall, Critical Escalation to L2/IT to remove web shell & patch upload flaw |
