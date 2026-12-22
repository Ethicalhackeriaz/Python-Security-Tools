# Python Security Tools

A practical collection of small, readable Python utilities for defensive security,
asset inventory, security hygiene, and authorized lab work.

## Included
- `url_header_audit.py` — inspect HTTP response security headers for a URL.
- `file_hash.py` — calculate SHA-256 hashes for integrity checks.
- `password_audit.py` — locally estimate password length/character variety; never sends data.
- `requirements.txt` — standard-library-only project (no install required).

## Quick start
```bash
python tools/file_hash.py ./sample.txt
python tools/url_header_audit.py https://example.com
python tools/password_audit.py
```
The URL checker makes one normal HTTP request to the URL you provide. Use only on
systems you are authorized to assess. See `docs/USAGE.md`.

# Security and Responsible Use

This repository is for education, defensive security, and authorized testing only.
Only test systems you own or have explicit written permission to assess. Do not
upload credentials, private keys, tokens, personal data, malware samples, or
client-sensitive evidence. Use isolated lab environments for suspicious files.
