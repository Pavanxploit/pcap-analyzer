# Automated Packets Analyzer

A dependency-free network forensics project that parses PCAP/PCAPNG files, builds flow and host intelligence, detects suspicious behavior, and presents the results in a SOC-style web dashboard.

## Industry-Focused Features

- PCAP and PCAPNG upload support through a local web app.
- Ethernet, IPv4, IPv6, ARP, TCP, UDP, ICMP, DNS, HTTP, TLS SNI, SSH, QUIC/HTTPS, NTP, and SSDP extraction.
- Automated detections for port scans, cleartext secrets, DNS tunneling indicators, suspicious TLDs, high NXDOMAIN volume, risky exposed services, beaconing, large outbound transfers, suspicious HTTP clients, and ARP spoofing.
- Risk scoring with executive summary, analyst recommendations, and MITRE ATT&CK mapping.
- Flow table, packet timeline, protocol distribution, DNS intelligence, HTTP/TLS view, and network map.
- JSON and HTML report export.
- CLI mode for automation and future SIEM/SOAR integration.

## Run the Web App

Use the bundled Python runtime from Codex, or any Python 3.11+ installation:

```powershell
cd "C:\Users\jeeva\Documents\New project\automated-pcap-analyzer"
python server.py --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000), upload a `.pcap` or `.pcapng`, or click `Sample`.

## Generate the Sample Capture

```powershell
python samples\generate_sample.py
```

This writes `samples/suspicious_dns_http.pcap`, which contains synthetic suspicious DNS, HTTP credential exposure, scanning, beaconing, and ARP spoofing patterns.

## CLI Usage

```powershell
python -m analyzer samples\suspicious_dns_http.pcap --json
python -m analyzer samples\suspicious_dns_http.pcap --out reports\analysis.json
```

## How Threat Scoring Works

The analyzer does not mark traffic as malicious just because a port is interesting. It uses multiple rule families:

- Reconnaissance: many TCP SYN probes or ICMP probes. A normal Nmap scan is shown as reconnaissance and packet-highlighted, but it is not scored as Critical by itself.
- Cleartext credentials: visible password, token, API key, Basic Auth, secret, or private-key markers in packet payloads. This is Critical.
- Weak or missing encryption: HTTP, legacy plaintext protocols, weak TLS versions, or weak ciphers.
- DNS tunneling indicators: long high-entropy domains, many labels, suspicious TLDs, or high NXDOMAIN volume.
- Risky service exposure: real non-probe sessions to services such as SMB, RDP, VNC, Redis, MongoDB, or Elasticsearch.
- Beaconing/exfiltration: regular connection intervals or large outbound transfers.
- ARP spoofing: one IP address observed with multiple MAC addresses.

Each alert includes a reason, evidence fields, and packet numbers. The dashboard also shows an Important Packets section so credential, cleartext, weak-encryption, scan, and other analyst-relevant packets are easy to locate even in large captures.

## Run Tests

```powershell
python -m unittest discover -s tests
```

## Future Enhancements

- Add optional enrichment adapters for AbuseIPDB, VirusTotal, MISP, OpenCTI, and internal CMDB data.
- Add a Sigma-like rule format so analysts can write custom network detections without changing Python code.
- Add supervised anomaly detection on flow features after collecting benign baseline captures.
- Export to STIX/TAXII, Elastic Common Schema, Splunk HEC, and Markdown incident reports.
- Add role-based project storage, case notes, and evidence chain metadata for team SOC workflows.
