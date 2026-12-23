# Python Security Tools

A practical collection of small, readable Python utilities for defensive security,
asset inventory, security hygiene, and authorized lab work.

## Included
- `url_header_audit.py` — inspect HTTP response security headers for a URL.
- `file_hash.py` — calculate SHA-256 hashes for integrity checks.
- `password_audit.py` — locally estimate password length/character variety; never sends data.
- `port_scan.py` — check a specified list of TCP ports on one authorized host.
- `dns_recon.py` / `tls_analyzer.py` — authorized DNS lookups and TLS metadata review.
- `api_security_audit.py` — inspect one API endpoint with a safe OPTIONS request.
- `service_banner.py` — read a banner from one explicitly chosen host and port.
- `os_fingerprint.py` — identify the local operating system (not remote fingerprinting).
- `dependency_audit.py` — optional wrapper for `pip-audit` against a local requirements file.
- `jwt_analyzer.py` — inspect JWT headers and claims locally; no signature verification.
- `email_header_analyzer.py` — review routing and authentication headers in a local email file.
- `packet_capture_analyzer.py` — summarize supported Ethernet/IPv4 PCAP files offline.
- `arp_cache.py` / `asset_inventory.py` — inspect the local device and its existing ARP cache.
- `log_analyzer.py` / `brute_force_detector.py` / `ids_log_monitor.py` — analyze local authentication logs.
- `reverse_shell_detector.py` — review saved process listings for suspicious indicators.
- `firewall_audit.py` / `cloud_config_audit.py` — review local firewall and IaC configuration files.
- `static_file_analyzer.py` / `secret_scanner.py` — inspect local files without executing them.
- `hash_identifier.py` / `hash_ioc_lookup.py` — identify likely hash formats or compare with a local IOC list.
- `localhost_honeypot.py` — run a demo listener bound only to loopback.
- `report_generator.py` — create a timestamped JSON report from findings.
- `requirements.txt` — standard-library-only project (no install required).

## Quick start
```bash
python -m tools.file_hash ./sample.txt
python -m tools.url_header_audit https://example.com
python -m tools.password_audit
python -m tools.port_scan 192.0.2.10 --ports 22,80,443
python -m tools.dns_recon example.com
python -m tools.tls_analyzer example.com
python -m tools.asset_inventory --json
python -m tools.packet_capture_analyzer capture.pcap
python -m tools.cloud_config_audit ./infra
```
The URL checker makes one normal HTTP request to the URL you provide. Use only on
systems you are authorized to assess. See `docs/USAGE.md`.

All commands use Python's standard library. The packet-capture parser supports
classic Ethernet PCAP with IPv4; it does not capture traffic or parse every
capture format. No tool exploits vulnerabilities, cracks passwords, or scans
cloud accounts. Some live-target checks are deliberately limited to one host or
endpoint and require prior authorization.
`dependency_audit.py` additionally requires the separately installed `pip-audit`
command; it is optional and is not included in `requirements.txt`.

# Security and Responsible Use

This repository is for education, defensive security, and authorized testing only.
Only test systems you own or have explicit written permission to assess. Do not
upload credentials, private keys, tokens, personal data, malware samples, or
client-sensitive evidence. Use isolated lab environments for suspicious files.
