import argparse
import socket
import ssl
from datetime import datetime, timezone

from .common import authorized_parser, validate_host


def analyze_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as connection:
        with context.wrap_socket(connection, server_hostname=host) as tls:
            certificate = tls.getpeercert()
            return {
                "host": host,
                "port": port,
                "protocol": tls.version(),
                "cipher": tls.cipher(),
                "subject": dict(item for group in certificate.get("subject", ()) for item in group),
                "issuer": dict(item for group in certificate.get("issuer", ()) for item in group),
                "not_before": certificate.get("notBefore"),
                "not_after": certificate.get("notAfter"),
            }


def main() -> None:
    parser = authorized_parser("Inspect TLS configuration and certificate metadata.")
    parser.add_argument("host", type=validate_host)
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()
    try:
        print(analyze_tls(args.host, args.port))
    except (OSError, ssl.SSLError) as exc:
        raise SystemExit(f"TLS analysis failed: {exc}")


if __name__ == "__main__":
    main()
