# Splunk SPL for SOC Tier 1 Investigations

Hands-on Splunk Search Processing Language (SPL) queries built and tested locally on **Splunk Enterprise** against simulated Windows, Sysmon, Firewall, and Web attack logs.

---

## 1. Core Filtering Rules
- Field names are **case-sensitive** (`EventCode`, `CommandLine`, `User`).
- Boolean operators must be **UPPERCASE** (`AND`, `OR`, `NOT`).
- Use `*` as a wildcard (`Image="*certutil.exe"`).

```spl
index=sysmon EventCode=1 Image="*certutil.exe" NOT User="SYSTEM"
```

---

## 2. Brute Force Detection (`stats count` + `sort`)
```spl
source="soc_lab_logs.csv" EventCode=4625
| stats count by src_ip, User
| sort -count
```

---

## 3. Port Scan Detection (`dc()` & `values()`)
- `dc(field)` = Distinct Count (unique values only).
- `values(field)` = Lists all unique values observed.

```spl
source="soc_lab_logs.csv" log_type="firewall"
| stats dc(dest_port) as unique_ports, values(dest_port) as scanned_ports by src_ip
```

---

## 4. Clean Investigation Timeline (`table`)
```spl
source="soc_lab_logs.csv" log_type="sysmon"
| table _time, User, Image, CommandLine
```

---

## 5. Web Directory Scanning Detection (`status=404`)
```spl
source="soc_lab_logs.csv" log_type="web" status=404
| stats count, values(uri) as targeted_paths by src_ip
| sort -count
```
