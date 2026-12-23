import argparse
import socket

from .common import authorized_parser, validate_host


def read_banner(host: str, port: int, timeout: float = 2.0) -> str:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    with socket.create_connection((host, port), timeout=timeout) as connection:
        connection.settimeout(timeout)
        try:
            data = connection.recv(512)
        except socket.timeout:
            data = b""
    return data.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ").strip()


def main() -> None:
    parser = authorized_parser("Read an unsolicited service banner from one authorized host and port.")
    parser.add_argument("host", type=validate_host)
    parser.add_argument("port", type=int)
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()
    try:
        banner = read_banner(args.host, args.port, args.timeout)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Banner read failed: {exc}")
    print(banner or "Connected; no unsolicited banner received.")


if __name__ == "__main__":
    main()
