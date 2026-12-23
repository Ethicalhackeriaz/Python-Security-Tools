import argparse
import re
from pathlib import Path

from .common import authorized_parser


INDICATORS = (
    ("Shell with network redirection", re.compile(r"/dev/(?:tcp|udp)/")),
    ("Netcat execution option", re.compile(r"\bnc(?:\.openbsd|\.traditional)?\b.*\s-[ec]\b", re.I)),
    ("Python socket and shell indicators", re.compile(r"\bpython(?:3)?\b.*\b(?:socket|pty)\b.*\b(?:exec|spawn)\b", re.I)),
    ("Shell with process substitution", re.compile(r"\b(?:bash|sh)\b.*(?:\b-i\b|/dev/tcp/)", re.I)),
)


def inspect_process_snapshot(text: str) -> list[dict]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for label, pattern in INDICATORS:
            if pattern.search(line):
                findings.append({"line": number, "indicator": label, "evidence": line[:240]})
    return findings


def main() -> None:
    parser = authorized_parser("Review a saved process listing for suspicious shell/network indicators.")
    parser.add_argument("file", type=Path, help="Text file created from an authorized local process listing")
    args = parser.parse_args()
    try:
        findings = inspect_process_snapshot(args.file.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise SystemExit(f"Cannot read process listing: {exc}")
    if not findings:
        print("No configured indicators found; this is not proof of a clean system.")
    for finding in findings:
        print(f"line {finding['line']}: {finding['indicator']}: {finding['evidence']}")


if __name__ == "__main__":
    main()
