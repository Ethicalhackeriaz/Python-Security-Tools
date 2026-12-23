import argparse
import email
import email.policy
from pathlib import Path

from .common import authorized_parser


def analyze_headers(path: Path) -> dict:
    with path.open("rb") as source:
        message = email.message_from_binary_file(source, policy=email.policy.default)
    auth = {
        "authentication-results": message.get("Authentication-Results"),
        "received-spf": message.get("Received-SPF"),
        "dkim-signature": message.get("DKIM-Signature"),
    }
    return {
        "from": message.get("From"),
        "to": message.get("To"),
        "subject": message.get("Subject"),
        "date": message.get("Date"),
        "authentication": auth,
        "received_hops": len(message.get_all("Received", [])),
    }


def main() -> None:
    parser = authorized_parser("Analyze a local email header file.")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        result = analyze_headers(args.file)
    except OSError as exc:
        raise SystemExit(f"Cannot read email file: {exc}")
    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
