import argparse
import json
import platform

from .common import authorized_parser


def fingerprint_local_os() -> dict:
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
    }


def main() -> None:
    parser = authorized_parser("Identify the local operating system; does not fingerprint remote hosts.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = fingerprint_local_os()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for key, value in result.items():
            print(f"{key}: {value or 'unknown'}")


if __name__ == "__main__":
    main()
