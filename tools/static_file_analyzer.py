import argparse
import hashlib
import math
from collections import Counter
from pathlib import Path

from .common import authorized_parser


SUSPICIOUS_STRINGS = (
    b"powershell",
    b"cmd.exe",
    b"/bin/sh",
    b"curl ",
    b"wget ",
)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def analyze_file(path: Path) -> dict:
    data = path.read_bytes()
    lowercase = data.lower()
    return {
        "path": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(shannon_entropy(data), 3),
        "suspicious_strings": [value.decode("ascii") for value in SUSPICIOUS_STRINGS if value in lowercase],
    }


def main() -> None:
    parser = authorized_parser("Perform non-executing static inspection of a local file.")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        result = analyze_file(args.file)
    except OSError as exc:
        raise SystemExit(f"Cannot read file: {exc}")
    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
