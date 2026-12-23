import argparse
import time
from pathlib import Path

from .brute_force_detector import FAILED_LOGIN, IP_ADDRESS
from .common import authorized_parser


def monitor(path: Path, interval: float = 1.0) -> None:
    if interval <= 0:
        raise ValueError("Polling interval must be positive.")
    with path.open(encoding="utf-8", errors="replace") as log_file:
        log_file.seek(0, 2)
        while True:
            line = log_file.readline()
            if not line:
                time.sleep(interval)
                continue
            if FAILED_LOGIN.search(line):
                match = IP_ADDRESS.search(line)
                address = match.group(0) if match else "unknown source"
                print(f"ALERT failed-login: {address}", flush=True)


def main() -> None:
    parser = authorized_parser("Monitor a local log for failed-login events; takes no response actions.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--interval", type=float, default=1.0)
    args = parser.parse_args()
    try:
        monitor(args.file, args.interval)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Monitor failed: {exc}")
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
