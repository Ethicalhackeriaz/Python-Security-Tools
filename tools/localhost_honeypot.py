import argparse
import socketserver
from datetime import datetime, timezone

from .common import authorized_parser


class EventHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(1.0)
        try:
            self.request.recv(128)
        except OSError:
            pass
        timestamp = datetime.now(timezone.utc).isoformat()
        print(f"{timestamp} connection from {self.client_address[0]}:{self.client_address[1]}", flush=True)


class LocalHoneypot(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    parser = authorized_parser("Run a demo TCP honeypot bound to localhost only; it records peer metadata.")
    parser.add_argument("--port", type=int, default=2222)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        with LocalHoneypot(("127.0.0.1", args.port), EventHandler) as server:
            print(f"Listening on 127.0.0.1:{args.port}; press Ctrl+C to stop.")
            server.serve_forever()
    except OSError as exc:
        raise SystemExit(f"Honeypot could not start: {exc}")
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
