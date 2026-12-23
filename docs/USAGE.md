# Usage and Limitations

These scripts are intentionally small and transparent. They are not a replacement
for a professional assessment, a password manager, or a secure development process.

## Safe workflow
1. Work in a virtual environment where practical.
2. Review the source before running any script.
3. Use network checks only against one host or URL for which you have written authorization.
4. Analyze packet captures, mail, logs, configuration and process listings locally; treat output as sensitive client data.
5. Hash evidence files before and after transfer to check integrity.
6. Never place secrets in command history, screenshots, reports, or Git commits.

## Platform support
The scripts target Python 3.11+ and use the standard library. Run commands from
the repository root with `python -m tools.<script>` (or `python3` on Linux).
This works from Linux or Windows terminals. The local ARP
cache reader uses `/proc/net/arp` on Linux and `arp -a` on other platforms.
Network permission and firewall policy may affect results.

## Scope and limitations
- `port_scan.py` makes TCP connection attempts only for the explicitly listed ports on one host.
- `url_header_audit.py` and `api_security_audit.py` make a single HTTP request per invocation.
- `dns_recon.py` resolves the supplied hostname and only the explicitly supplied subdomain labels.
- `service_banner.py` connects to one explicitly selected TCP port and reads only unsolicited service data.
- `dependency_audit.py` requires the optional `pip-audit` command, which is not installed by this repository.
- `packet_capture_analyzer.py` reads classic Ethernet/IPv4 PCAP files offline; it does not sniff traffic.
- Cloud, firewall, secret, and reverse-shell utilities inspect local files or snapshots; they do not change systems.
- The localhost honeypot binds to `127.0.0.1` and does not store received payloads.
- Heuristic matches are leads for manual validation, not proof of vulnerability or compromise.
- No tool performs exploitation, credential guessing/cracking, remote directory brute-force, or cloud-account scanning.
- Remote OS fingerprinting and active ARP discovery are not included; use local inventory/cache inspection instead.
