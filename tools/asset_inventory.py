import argparse
import json
import platform
import socket

from .common import authorized_parser


def inventory() -> dict:
    hostname = socket.gethostname()
    addresses = sorted({
        address
        for address in socket.gethostbyname_ex(hostname)[2]
        if address != "127.0.0.1"
    })
    return {
        "hostname": hostname,
        "addresses": addresses,
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "architecture": platform.machine(),
    }


def main() -> None:
    parser = authorized_parser("Create a local asset inventory for the current device.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = inventory()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for key, value in result.items():
            print(f"{key}: {value}")


if __name__ == "__main__":
    main()
