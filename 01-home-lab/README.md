# Home SOC Lab Architecture (Wazuh SIEM + Sysmon)

This directory documents the design, deployment, and troubleshooting of my local **Security Operations Center (SOC)** home lab.

---

## Lab Components
| Component | Role | Platform | Status |
|---|---|---|---|
| **Wazuh SIEM (v4.9.2)** | Indexer, Manager, Filebeat & Web Dashboard | Ubuntu 24.04.5 LTS (VirtualBox, Bridged) | Operational |
| **Windows Endpoint** | Victim / Monitored Host + Sysmon + Wazuh Agent | Windows VM | Next |
| **Atomic Red Team** | Adversary Emulation & Telemetry Validation | MITRE ATT&CK Techniques | Planned |

---

## Deployment Notes & Troubleshooting Lessons
- **Storage Allocation:** Expanded Ubuntu LVM root volume (`lvextend -l +100%FREE` + `resize2fs`) prior to SIEM installation so Wazuh Indexer has sufficient storage.
- **Service & Package Recovery:** Resolved interrupted `dpkg` state (`pre-removal script exit 127`) and port conflicts (`1515`, `55000`, `9200`) by cleanly purging broken package state and reinstalling Wazuh All-in-One (`wazuh-install.sh -a`).
- **Verification:** Confirmed `wazuh-indexer`, `wazuh-manager`, `filebeat`, and `wazuh-dashboard` active and accessible over HTTPS (port `443`).
