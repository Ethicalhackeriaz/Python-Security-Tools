# Tools

All tools use the Python standard library. Read `docs/USAGE.md` before using them
with client data or authorized targets.

| Tool | Purpose |
|---|---|
| `api_security_audit.py` | Inspect one API endpoint with a safe OPTIONS request |
| `arp_cache.py` | Read the local ARP cache without sending probes |
| `asset_inventory.py` | Report local host and platform metadata |
| `brute_force_detector.py` | Detect repeated failed logins in local logs |
| `cloud_config_audit.py` | Flag common risks in local IaC/config files |
| `dependency_audit.py` | Optional wrapper for locally installed `pip-audit` |
| `dns_recon.py` | Resolve a host and explicitly supplied DNS labels |
| `email_header_analyzer.py` | Review routing and authentication headers in a local email file |
| `file_hash.py` | Calculate SHA-256 integrity hashes |
| `firewall_audit.py` | Review a saved iptables ruleset |
| `hash_identifier.py` | Identify likely hash formats; does not crack |
| `hash_ioc_lookup.py` | Compare a local file hash with a local JSON IOC list |
| `ids_log_monitor.py` | Watch a local log for authentication-failure events |
| `jwt_analyzer.py` | Inspect JWT structure and basic claims locally |
| `localhost_honeypot.py` | Demonstration TCP listener bound to `127.0.0.1` |
| `log_analyzer.py` | Summarize authentication failures in local logs |
| `packet_capture_analyzer.py` | Summarize supported Ethernet/IPv4 PCAP captures offline |
| `password_audit.py` | Give local password-length and character-group feedback |
| `port_scan.py` | Check explicitly supplied TCP ports on one host |
| `report_generator.py` | Create a timestamped JSON report from findings |
| `reverse_shell_detector.py` | Review a saved process listing for suspicious indicators |
| `secret_scanner.py` | Find likely secrets in local files |
| `service_banner.py` | Read an unsolicited banner from one host and port |
| `static_file_analyzer.py` | Inspect local files without executing them |
| `tls_analyzer.py` | Inspect TLS certificate metadata and negotiated protocol |
| `url_header_audit.py` | Inspect common HTTP response security headers |
| `os_fingerprint.py` | Identify the local operating system only |
