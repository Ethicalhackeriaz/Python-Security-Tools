import argparse
import socket
from typing import Iterable

from .common import authorized_parser, validate_host


def dns_lookup(host: str) -> dict[str, list[str]]:
    records: dict[str, list[str]] = {"addresses": []}
    try:
        entries = socket.getaddrinfo(host, None)
        records["addresses"] = sorted({item[4][0] for item in entries})
    except socket.gaierror as exc:
        records["error"] = [str(exc)]
    return records


def subdomain_lookup(hosts: Iterable[str], timeout: float = 2.0) -> list[dict]:
    del timeout  # DNS resolution has no portable per-call timeout in the standard library.
    found = []
    for host in hosts:
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
            found.append({"host": host, "addresses": addresses})
        except socket.gaierror:
            continue
    return found


def main() -> None:
    parser = authorized_parser("Resolve DNS names for authorized assets.")
    parser.add_argument("host", type=validate_host)
    parser.add_argument("--subdomain", action="append", help="Additional label to check")
    args = parser.parse_args()
    print(dns_lookup(args.host))
    if args.subdomain:
        names = [f"{label}.{args.host}" for label in args.subdomain]
        for result in subdomain_lookup(names):
            print(result)


if __name__ == "__main__":
    main()
