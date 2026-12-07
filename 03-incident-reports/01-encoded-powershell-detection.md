# Detection & Triage Report #1: Suspicious Encoded PowerShell Execution (`T1059.001`)

## 1. Executive Summary
Attackers frequently abuse `powershell.exe -EncodedCommand` (`-enc`) to obfuscate malicious payloads and bypass basic command-line string matching. I engineered a custom **Wazuh SIEM** detection rule consuming **Sysmon Event ID 1** telemetry and validated it end-to-end on a monitored Windows endpoint (`WIN-SOC-PC`).

---

## 2. Environment & Telemetry Pipeline
- **SIEM:** Wazuh v4.9.2 (Ubuntu 24.04.5 LTS)
- **Endpoint Telemetry:** Sysmon v15.22 (`SwiftOnSecurity` configuration) + Wazuh Agent (`Microsoft-Windows-Sysmon/Operational` eventchannel)
- **MITRE ATT&CK Mapping:** `T1059.001` — Command and Scripting Interpreter: PowerShell

---

## 3. Detection Logic (`Rule ID: 100101`, Severity: High / Level 12)
- **Parent Group:** `sysmon_event1` (Sysmon Process Creation)
- **Condition 1:** `win.eventdata.image` matches `(?i)powershell\.exe$`
- **Condition 2:** `win.eventdata.commandLine` matches `(?i)\s-(e|ec|enc|encodedcommand)\s`
- **Rule File:** [`02-detection-rules/sysmon-encoded-powershell.xml`](../02-detection-rules/sysmon-encoded-powershell.xml)

---

## 4. Validation & Triage Workflow
1. **Benign Simulation Executed:**
   Encoded `Write-Output "SOC-Detection-Test-OK"` in UTF-16LE Base64 and invoked `powershell.exe -NoProfile -enc <payload>`.
2. **Alert Verification:**
   Confirmed High-Severity (Level 12) alert triggered immediately in Wazuh Dashboard (`Active Agents: 1`).
3. **SOC Analyst Triage Steps for Real Alerts:**
   - Extract the Base64 string from `win.eventdata.commandLine` and decode (UTF-16LE) via CyberChef or PowerShell.
   - Check `win.eventdata.parentImage` (escalate immediately if spawned by `winword.exe`, `excel.exe`, `outlook.exe`, or `w3wp.exe`).
   - Correlate with Sysmon Event ID 3 (Network Connection) and Event ID 11 (FileCreate) on the same `processGuid`.
