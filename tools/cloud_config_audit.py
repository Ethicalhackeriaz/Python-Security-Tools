import argparse
import re
from pathlib import Path

from .common import authorized_parser


CHECKS = (
    ("Publicly exposed CIDR", re.compile(r"""(?:cidr_blocks|source_ranges?)\s*=\s*\[[^\]]*["']0\.0\.0\.0/0["']""", re.I)),
    ("Public access enabled", re.compile(r"""(?:publicly_accessible|public_access|allow_public_access)\s*=\s*true""", re.I)),
    ("Object ownership is public", re.compile(r"""(?:acl|access_control)\s*=\s*["']public(?:-read|-read-write)?["']""", re.I)),
    ("Encryption disabled", re.compile(r"""(?:encrypted|encryption_enabled)\s*=\s*false""", re.I)),
)


def audit_config(text: str) -> list[dict]:
    findings = []
    for line_number, line in enumerate(text.splitlines(), 1):
        for label, pattern in CHECKS:
            if pattern.search(line):
                findings.append({"line": line_number, "finding": label})
    return findings


def audit_path(path: Path) -> list[dict]:
    if path.is_file():
        candidates = [path]
    elif path.is_dir():
        candidates = [
            item for item in path.rglob("*")
            if item.is_file() and item.suffix.lower() in {".tf", ".tfvars", ".json", ".yaml", ".yml"}
        ]
    else:
        raise ValueError(f"Path does not exist: {path}")
    results = []
    for candidate in candidates:
        for finding in audit_config(candidate.read_text(encoding="utf-8", errors="replace")):
            results.append({"file": str(candidate), **finding})
    return results


def main() -> None:
    parser = authorized_parser("Check local infrastructure-as-code for common risky settings.")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        findings = audit_path(args.path)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Configuration audit failed: {exc}")
    if not findings:
        print("No configured checks matched; this is not a full cloud security assessment.")
    for finding in findings:
        print(f"{finding['file']}:{finding['line']}  REVIEW: {finding['finding']}")


if __name__ == "__main__":
    main()
