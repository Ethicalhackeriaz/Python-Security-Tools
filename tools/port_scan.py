import argparse
import socket

from .common import authorized_parser, validate_host


COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    3389: "rdp",
}


def scan_port(host: str, port: int, timeout: float = 0.5) -> bool:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (TimeoutError, ConnectionRefusedError, socket.timeout):
        return False


def main() -> None:
    parser = authorized_parser("Check common TCP ports on one authorized host.")
    parser.add_argument("host", type=validate_host)
    parser.add_argument("--ports", default="21,22,25,53,80,110,143,443,445,3389")
    parser.add_argument("--timeout", type=float, default=0.5)
    args = parser.parse_args()

    try:
        ports = sorted({int(item.strip()) for item in args.ports.split(",") if item.strip()})
    except ValueError:
        parser.error("--ports must be a comma-separated list of integers")

    for port in ports:
        try:
            open_port = scan_port(args.host, port, args.timeout)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"Scan failed: {exc}")
        if open_port:
            print(f"OPEN  {port}/tcp  {COMMON_PORTS.get(port, 'unknown')}")


if __name__ == "__main__":
    main()
