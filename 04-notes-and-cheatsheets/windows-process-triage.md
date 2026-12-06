# Windows Process Tree & Sysinternals Triage

Understanding **Parent-Child process relationships** and binary verification is critical for spotting malicious execution, process masquerading, and living-off-the-land (LOLBins) attacks.

---

## 1. Process Explorer SOC Setup (`procexp`)
Enable these two built-in verification features immediately:
1. `Options` -> **Verify Image Signatures** (verifies digital signatures to catch unsigned/spoofed binaries).
2. `Options` -> `VirusTotal.com` -> **Check VirusTotal.com** (submits running process hashes to VirusTotal for instant multi-engine reputation checks).

---

## 2. Normal vs. Suspicious Parent-Child Trees
| Process | Expected Parent | Red Flag Parent (Investigate!) |
|---|---|---|
| `svchost.exe` | `services.exe` | `explorer.exe`, `cmd.exe`, `powershell.exe` |
| `powershell.exe` / `cmd.exe` | `explorer.exe`, `WindowsTerminal.exe` | `winword.exe`, `excel.exe`, `outlook.exe`, `w3wp.exe` |
| `lsass.exe` | `wininit.exe` | Anything else, or >1 instance of `lsass.exe` |

---

## 3. Quick Triage Checks
- **Color Coding in Process Explorer:** Purple = packed/compressed image (inspect closely); Pink = service; Blue = own user process.
- **Orphan Processes:** Processes aligned to the far left (like `Spotify.exe` or `Discord.exe`) simply mean their parent process already exited.
- **TCP 3-Way Handshake in Wireshark:** Before any `HTTP GET`, Wireshark captures `[SYN]` -> `[SYN, ACK]` -> `[ACK]` on the same `tcp.stream`.
