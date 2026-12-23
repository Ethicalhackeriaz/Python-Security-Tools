import argparse
import re

from .common import authorized_parser


FORMATS = (
    ("Argon2", re.compile(r"^\$argon2(?:id|i|d)\$")),
    ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
    ("scrypt", re.compile(r"^\$scrypt\$")),
    ("MD5", re.compile(r"^[0-9a-fA-F]{32}$")),
    ("SHA-1", re.compile(r"^[0-9a-fA-F]{40}$")),
    ("SHA-256", re.compile(r"^[0-9a-fA-F]{64}$")),
    ("SHA-512", re.compile(r"^[0-9a-fA-F]{128}$")),
)


def identify_hash(value: str) -> list[str]:
    return [name for name, pattern in FORMATS if pattern.fullmatch(value)]


def main() -> None:
    parser = authorized_parser("Identify likely hash formats locally; this does not crack hashes.")
    parser.add_argument("hash")
    args = parser.parse_args()
    matches = identify_hash(args.hash.strip())
    print(", ".join(matches) if matches else "Unknown format")
    if len(matches) > 1:
        print("Length-based identification is ambiguous; confirm using trusted context.")


if __name__ == "__main__":
    main()
