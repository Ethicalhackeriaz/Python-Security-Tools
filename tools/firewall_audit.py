import argparse
from pathlib import Path

from .common import authorized_parser


def audit_iptables(text: str) -> list[dict]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        rule = line.strip()
        if not rule or rule.startswith("#") or not rule.startswith("-A "):
            continue
        upper = rule.upper()
        if "-J ACCEPT" not in upper and "--JUMP ACCEPT" not in upper:
            continue
        if "-A INPUT" in upper and not any(option in upper for option in (" -S ", " --SOURCE ")):
            findings.append({
                "line": number,
                "severity": "review",
                "message": "Inbound ACCEPT rule has no explicit source restriction.",
            })
        if "0.0.0.0/0" in upper or "::/0" in upper:
            findings.append({
                "line": number,
                "severity": "review",
                "message": "Rule includes an unrestricted network range; verify port and direction.",
            })
    return findings


def main() -> None:
    parser = authorized_parser("Review a saved iptables ruleset locally; does not change firewall rules.")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        findings = audit_iptables(args.file.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise SystemExit(f"Cannot read ruleset: {exc}")
    if not findings:
        print("No simple broad-allow indicators found.")
    for finding in findings:
        print(f"{finding['severity'].upper()} line {finding['line']}: {finding['message']}")


if __name__ == "__main__":
    main()
