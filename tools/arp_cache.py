import argparse
import platform
import re
import subprocess

from .common import authorized_parser


IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


def parse_arp_output(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        ip = IPV4.search(line)
        mac = MAC.search(line)
        if ip and mac:
            entries.append({"ip": ip.group(0), "mac": mac.group(0).lower()})
    return entries


def local_arp_cache() -> list[dict]:
    command = ["arp", "-a"]
    if platform.system() == "Linux":
        try:
            with open("/proc/net/arp", encoding="utf-8") as arp_file:
                rows = arp_file.read().splitlines()[1:]
            entries = []
            for row in rows:
                columns = row.split()
                if len(columns) >= 4 and MAC.fullmatch(columns[3]):
                    entries.append({"ip": columns[0], "mac": columns[3].lower()})
            return entries
        except OSError:
            pass
    result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Could not read the local ARP cache.")
    return parse_arp_output(result.stdout)


def main() -> None:
    parser = authorized_parser("Read the current device's ARP cache; performs no network probes.")
    parser.add_argument("--input", help="Parse a saved 'arp -a' output instead of the local cache")
    args = parser.parse_args()
    try:
        if args.input:
            with open(args.input, encoding="utf-8") as source:
                entries = parse_arp_output(source.read())
        else:
            entries = local_arp_cache()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"ARP cache read failed: {exc}")
    for entry in entries:
        print(f"{entry['ip']}  {entry['mac']}")


if __name__ == "__main__":
    main()
