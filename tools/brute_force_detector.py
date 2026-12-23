import argparse
import re
from collections import Counter
from pathlib import Path

from .common import authorized_parser


FAILED_LOGIN = re.compile(r"(failed login|authentication failure|invalid password|login failed)", re.I)
IP_ADDRESS = re.compile(r"(?<![\d])(?:\d{1,3}\.){3}\d{1,3}(?![\d])")


def detect_brute_force(text: str, threshold: int = 5) -> dict:
    if threshold < 1:
        raise ValueError("Threshold must be positive.")
    counts = Counter()
    total = 0
    for line in text.splitlines():
        if FAILED_LOGIN.search(line):
            total += 1
            match = IP_ADDRESS.search(line)
            if match:
                counts[match.group(0)] += 1
    return {
        "failed_events": total,
        "threshold": threshold,
        "suspected_sources": {address: count for address, count in counts.items() if count >= threshold},
    }


def main() -> None:
    parser = authorized_parser("Detect repeated failed logins in a local log; takes no response actions.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    args = parser.parse_args()
    try:
        result = detect_brute_force(args.file.read_text(encoding="utf-8", errors="replace"), args.threshold)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Log analysis failed: {exc}")
    print(result)


if __name__ == "__main__":
    main()
