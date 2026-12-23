import argparse
import hashlib
import json
from pathlib import Path

from .common import authorized_parser


def lookup_hash(file_path: Path, database_path: Path) -> dict:
    digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
    database = json.loads(database_path.read_text(encoding="utf-8"))
    if not isinstance(database, list) or not all(isinstance(item, str) for item in database):
        raise ValueError("IOC database must be a JSON array of hash strings.")
    matches = digest.lower() in {item.strip().lower() for item in database}
    return {"sha256": digest, "match": matches}


def main() -> None:
    parser = authorized_parser("Compare a local file hash with a local JSON IOC list.")
    parser.add_argument("file", type=Path)
    parser.add_argument("database", type=Path, help="JSON array of SHA-256 values")
    args = parser.parse_args()
    try:
        result = lookup_hash(args.file, args.database)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"IOC lookup failed: {exc}")
    print(f"SHA256: {result['sha256']}")
    print("MATCH" if result["match"] else "No match in supplied local IOC list")


if __name__ == "__main__":
    main()
