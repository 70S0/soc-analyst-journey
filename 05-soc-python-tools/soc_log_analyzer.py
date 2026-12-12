import csv
import sys


def defang(s):
    return s.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def main():
    log_file = sys.argv[1] if len(sys.argv) > 1 else r"D:\soc_lab_logs.csv"

    failed_logins = {}
    scanned_ports = {}
    not_found_hits = {}
    findings = []

    with open(log_file, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ltype = row.get("log_type", "").strip().lower()
            ip = row.get("src_ip", "").strip()
            user = row.get("User", "").strip()
            host = row.get("host", "").strip()
            code = row.get("EventCode", "").strip()
            port = row.get("dest_port", "").strip()
            cmd = row.get("CommandLine", "").strip()
            uri = row.get("uri", "").strip()
            status = row.get("status", "").strip()

            if ltype == "windows" and code == "4625" and ip:
                key = (ip, user)
                failed_logins[key] = failed_logins.get(key, 0) + 1

            elif ltype == "firewall" and ip and port:
                if ip not in scanned_ports:
                    scanned_ports[ip] = set()
                scanned_ports[ip].add(port)

            elif ltype == "sysmon" and cmd:
                low = cmd.lower()
                if "vssadmin" in low and "delete" in low:
                    findings.append(f"[CRITICAL] Shadow copy deletion (T1490) on {host} ({user}): {defang(cmd)}")
                elif "certutil" in low and "urlcache" in low:
                    findings.append(f"[HIGH] Certutil download (T1105) on {host} ({user}): {defang(cmd)}")
                elif " -enc " in low or " -encodedcommand " in low:
                    findings.append(f"[HIGH] Encoded PowerShell (T1059.001) on {host} ({user}): {defang(cmd)}")
                elif "lsass" in low:
                    findings.append(f"[CRITICAL] Possible LSASS access (T1003.001) on {host} ({user}): {defang(cmd)}")

            elif ltype == "web" and ip:
                if status == "404":
                    not_found_hits[ip] = not_found_hits.get(ip, 0) + 1
                if "' or '" in uri.lower() or "union select" in uri.lower():
                    findings.append(f"[HIGH] SQLi attempt from {defang(ip)} (status {status}): {uri}")
                if "../" in uri or "..\\" in uri:
                    findings.append(f"[HIGH] Path traversal from {defang(ip)} (status {status}): {uri}")

    for (ip, user), cnt in failed_logins.items():
        if cnt >= 5:
            findings.append(f"[HIGH] Brute force (T1110) from {defang(ip)} against '{user}' ({cnt} failed logins)")

    for ip, ports in scanned_ports.items():
        if len(ports) >= 5:
            plist = ", ".join(sorted(ports, key=int))
            findings.append(f"[MEDIUM] Port scan (T1046) from {defang(ip)} ({len(ports)} ports: {plist})")

    for ip, cnt in not_found_hits.items():
        if cnt >= 4:
            findings.append(f"[MEDIUM] Directory scan (T1595) from {defang(ip)} ({cnt} x 404)")

    print(f"Checked: {log_file} | Alerts: {len(findings)}\n")
    for item in findings:
        print("-", item)


if __name__ == "__main__":
    main()
