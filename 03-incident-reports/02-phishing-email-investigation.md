# Incident Investigation Report #2: Credential Harvesting Phishing Email (`T1566.002`)

## 1. Alert Summary
Investigated a suspicious "Urgent Microsoft 365 Account Suspension" email reported by an internal user (`a.hassan@company.com`). Header authentication checks and payload inspection confirmed **Sender Spoofing** and a **Credential Harvesting** link (**True Positive**).

- **MITRE ATT&CK:** `T1566.002` — Phishing: Spearphishing Link
- **Verdict:** Malicious (True Positive)

---

## 2. Email Header Analysis
| Field | Observed Value | Analysis |
|---|---|---|
| **Display `From`** | `security-alert@microsoft.com` | Spoofed brand identity |
| **`Return-Path`** | `mailer@login-verify-ms365-support[.]ru` | Mismatched external Russian domain |
| **`Received` IP** | `185.234.219[.]44` | Unauthorized sending mail server |
| **`SPF`** | `fail` | IP not authorized in `microsoft.com` SPF record |
| **`DKIM`** | `none` | Missing cryptographic signature |
| **`DMARC`** | `fail (action=quarantine)` | Failed domain alignment |

---

## 3. Extracted IOCs (Defanged)
- **Sender Domain:** `login-verify-ms365-support[.]ru`
- **Sender / Hosting IP:** `185.234.219[.]44`
- **Credential Harvesting URL:** `hxxp://185.234.219[.]44/ms365/auth/login.php`

---

## 4. Containment & Remediation Playbook
1. **Email Purge:** Search mail gateway for all messages from `login-verify-ms365-support[.]ru` or IP `185.234.219[.]44` and purge from all inboxes.
2. **Network / Proxy Block:** Block `185.234.219[.]44` and `login-verify-ms365-support[.]ru` at the firewall, DNS filter, and web proxy.
3. **SIEM Hunt (Wazuh / Sysmon):** Query proxy/DNS logs and Sysmon Event ID 3 (`NetworkConnect`) & Event ID 22 (`DNSEvent`) to check if any internal host clicked the URL. If clicked, force password reset + revoke active sessions/MFA tokens immediately.
