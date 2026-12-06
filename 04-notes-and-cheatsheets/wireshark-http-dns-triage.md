# Wireshark HTTP & DNS Triage (SOC Baseline Notes)

## 1. Essential Display Filters
- `dns` — Isolate domain name resolution queries and responses (identify suspicious/C2 domains).
- `http` — Isolate unencrypted web traffic (`GET`, `POST`, status codes, `User-Agent` headers).
- `http.request.method == "GET"` — Filter only HTTP GET requests.

---

## 2. Inspecting Full Conversations (`Follow -> HTTP Stream`)
Right-clicking an HTTP packet and selecting **Follow -> HTTP Stream** reconstructs the full client-server conversation:
- **Request (Client -> Server):** Shows requested URI, `Host`, and `User-Agent`.
- **Response (Server -> Client):** Shows status code (`200 OK`) and payload/body.

---

## 3. Baseline vs. Suspicious Indicators (`User-Agent`)
Knowing normal Windows background traffic prevents **False Positives**:
- **Benign Windows Noise Observed:**
  - `GET /connecttest.txt` to `www.msftconnecttest.com` with `User-Agent: Microsoft NCSI` (Windows Network Connectivity Status Indicator).
- **Suspicious Indicators to Escalate:**
  - Non-browser `User-Agent` strings (`curl/...`, `python-requests/...`, `Wget`, or anomalous/empty strings) making unexpected outbound requests or downloading executables/scripts.
