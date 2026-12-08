# Networking Fundamentals for SOC Analysts

Core networking concepts from TryHackMe (`What is Networking?` & `Intro to LAN`) mapped directly to Security Operations Center (SOC) investigations.

---

## 1. Device Identification: IP vs. MAC
- **IPv4 Address (Logical):** 32-bit address split into 4 **Octets** (`0-255`).
  - **Private IP:** Internal LAN addressing (`192.168.x.x`, `10.x.x.x`, `172.16.x.x-172.31.x.x`).
  - **Public IP:** Internet-facing address assigned by the ISP.
- **MAC Address (Physical):** 12-character hex hardware identifier burned into the NIC.
  - **SOC Threat (`MAC Spoofing`):** Attackers spoof a trusted device's MAC address to bypass NAC or Wi-Fi controls.

---

## 2. LAN Segmentation & Subnetting
- **Subnetting:** Dividing a large network into isolated subnets (using a 32-bit subnet mask) for performance and **security segmentation** (e.g., isolating Guest Wi-Fi from Corporate/Server subnets).
- **Key Addresses:**
  - **Network Address:** Start of the subnet (e.g., `192.168.1.0`).
  - **Host Address:** Individual endpoint IP (e.g., `192.168.1.100`).
  - **Default Gateway:** Router interface forwarding traffic outside the local subnet.

---

## 3. Essential LAN Protocols in Investigations
- **ICMP (`ping`):** Uses `Echo Request` / `Echo Reply` to test reachability. *SOC watch:* Ping sweeps (recon) or ICMP tunneling.
- **ARP (`Address Resolution Protocol`):** Maps IP -> MAC inside a LAN (`ARP Request` broadcast -> `ARP Reply`). *SOC watch:* `ARP Spoofing` / Man-in-the-Middle (MitM).
- **DHCP (`DORA` — Discover, Offer, Request, ACK):** Dynamically assigns IPs to endpoints. *SOC watch:* Essential in investigations to correlate a dynamic IP at a specific timestamp back to a physical device/MAC.
