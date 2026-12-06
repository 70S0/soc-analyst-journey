# Windows Security Event Logs Triage (SOC Cheatsheet)

In **Event Viewer** (`eventvwr.msc` -> `Windows Logs` -> `Security`), filtering for key authentication and execution Event IDs is the foundation of host-based alert triage.

---

## 1. Critical Authentication Event IDs
- **`4624`** — Successful Logon
- **`4625`** — Failed Logon (high volume in a short window = potential **Brute Force / Password Spray**)
- **`4672`** — Special Privileges Assigned to New Logon (admin/elevated session)
- **`4688`** — A New Process Has Been Created (enable command-line auditing for visibility)

---

## 2. Windows Logon Types (`Event 4624`)
| Logon Type | Meaning | SOC Context |
|---|---|---|
| **2** | Interactive | Physical keyboard logon at the machine |
| **3** | Network | Accessing shared folders/network resources (watch for lateral movement) |
| **5** | Service | Background Windows service started (commonly `NT AUTHORITY\SYSTEM`, SID `S-1-5-18`) |
| **7** | Unlock | Workstation unlocked by user |
| **10** | RemoteInteractive | Remote Desktop (**RDP**) logon — high priority to verify source IP |

---

## 3. Baseline Observation
- `Event 4624` with `TargetUserName: SYSTEM`, `TargetDomainName: NT AUTHORITY`, `TargetUserSid: S-1-5-18`, and `LogonType: 5` represents normal background Windows service startup.
