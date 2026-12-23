import argparse
import base64
import json
from datetime import datetime, timezone

from .common import authorized_parser


def decode_segment(segment: str) -> dict:
    padding = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding).decode("utf-8"))


def analyze_jwt(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain three dot-separated segments.")
    header = decode_segment(parts[0])
    payload = decode_segment(parts[1])
    findings = []
    if header.get("alg", "").lower() == "none":
        findings.append("CRITICAL: algorithm is 'none'")
    if "exp" not in payload:
        findings.append("WARNING: no expiration claim")
    elif payload["exp"] < datetime.now(timezone.utc).timestamp():
        findings.append("WARNING: token is expired")
    if "aud" not in payload:
        findings.append("INFO: no audience claim")
    return {"header": header, "payload": payload, "findings": findings}


def main() -> None:
    parser = authorized_parser("Inspect JWT structure locally without verification.")
    parser.add_argument("token", help="Token from an authorized test session")
    args = parser.parse_args()
    try:
        result = analyze_jwt(args.token)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SystemExit(f"Invalid JWT: {exc}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
