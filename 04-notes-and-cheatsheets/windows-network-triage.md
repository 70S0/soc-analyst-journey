# Windows Network-to-Process Triage (SOC Cheatsheet)

When investigating a suspicious outbound connection or non-standard port alert, the first goal is to map the **Network Connection** to the **Process (PID)**, verify its **Executable Path**, and inspect its **Command Line**.

---

## 1. Identify Active Connections & PIDs
```powershell
netstat -ano | findstr ESTABLISHED
```
- **Local Address:** Host IP and ephemeral port.
- **Foreign Address:** Destination IP and port (watch for non-standard ports outside `80`/`443`).
- **PID:** Process ID responsible for the connection.

---

## 2. Map PID to Process Name
```powershell
tasklist /fi "pid eq <PID>"
```

---

## 3. Verify Binary Path & Command Line (Spot Masquerading)
Attackers often rename malware to legitimate Windows process names (e.g., `svchost.exe` or `chrome.exe`) outside their expected directories.

```powershell
Get-Process -Id <PID> | Select-Object Name, Id, Path
```

If `Path` is empty (common for Microsoft Store / protected processes) or you need the full command-line arguments:
```powershell
Get-CimInstance Win32_Process -Filter "ProcessId=<PID>" | Select-Object Name, ExecutablePath, CommandLine
```

---

## 4. Triage Decision Checklist
- [ ] Is the destination port expected for the identified application? (e.g., `4070` for Spotify vs. unexpected outbound `4444`/`8080`)
- [ ] Is the executable running from a legitimate path (`C:\Program Files\...`, `C:\Windows\System32\...`) rather than `AppData` or `Temp`?
- [ ] Are the `CommandLine` arguments normal (no encoded PowerShell `-enc`, suspicious URLs, or living-off-the-land abuse)?
