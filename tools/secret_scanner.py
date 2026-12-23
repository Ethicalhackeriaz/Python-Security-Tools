import argparse
import re
from pathlib import Path

from .common import authorized_parser


PATTERNS = {
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"),
    "Private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "Generic assignment": re.compile(r"(?i)\b(?:password|secret|api[_-]?key|token)\s*[=:]\s*['\"]?[^\s'\"]{8,}"),
}


def scan_text(text: str) -> list[dict]:
    findings = []
    for line_number, line in enumerate(text.splitlines(), 1):
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append({"line": line_number, "type": name})
    return findings


def scan_path(path: Path) -> list[dict]:
    findings = []
    if path.is_file():
        text = path.read_text(encoding="utf-8", errors="replace")
        for finding in scan_text(text):
            findings.append({"file": str(path), **finding})
    elif path.is_dir():
        for candidate in path.rglob("*"):
            if candidate.is_file() and not {".git", ".venv", "venv", "__pycache__"}.intersection(candidate.parts):
                text = candidate.read_text(encoding="utf-8", errors="replace")
                for finding in scan_text(text):
                    findings.append({"file": str(candidate), **finding})
    else:
        raise ValueError(f"Path does not exist: {path}")
    return findings


def main() -> None:
    parser = authorized_parser("Scan source text for likely committed secrets.")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        findings = scan_path(args.path)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Secret scan failed: {exc}")
    if not findings:
        print("No likely secrets detected.")
        return
    for finding in findings:
        print(f"{finding['file']}:{finding['line']}  {finding['type']}")


if __name__ == "__main__":
    main()
