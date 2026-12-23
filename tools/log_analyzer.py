import argparse
import re
from collections import Counter
from pathlib import Path

from .common import authorized_parser


FAILED_LOGIN = re.compile(r"(failed login|authentication failure|invalid password|login failed)", re.I)
IP_ADDRESS = re.compile(r"(?<![\d])(?:\d{1,3}\.){3}\d{1,3}(?![\d])")


def analyze_log(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    failed = [line for line in lines if FAILED_LOGIN.search(line)]
    ips = Counter(match.group(0) for line in failed for match in IP_ADDRESS.finditer(line))
    return {"total_lines": len(lines), "failed_login_events": len(failed), "source_ips": dict(ips)}


def main() -> None:
    parser = authorized_parser("Summarize authentication failures in a local log.")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        result = analyze_log(args.file)
    except OSError as exc:
        raise SystemExit(f"Cannot read log: {exc}")
    print(f"Total lines: {result['total_lines']}")
    print(f"Failed-login events: {result['failed_login_events']}")
    for address, count in result["source_ips"].items():
        print(f"{address}: {count}")


if __name__ == "__main__":
    main()
