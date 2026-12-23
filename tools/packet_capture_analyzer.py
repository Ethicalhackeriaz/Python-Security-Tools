import argparse
import collections
import socket
import struct
from pathlib import Path

from .common import authorized_parser


MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
MAX_CAPTURED_PACKET = 16 * 1024 * 1024


def analyze_pcap(path: Path, packet_limit: int = 100_000) -> dict:
    counts = collections.Counter()
    flows = collections.Counter()
    packets_seen = 0
    with path.open("rb") as capture:
        global_header = capture.read(24)
        if len(global_header) != 24 or global_header[:4] not in MAGIC:
            raise ValueError("Unsupported or invalid classic PCAP file.")
        endian = MAGIC[global_header[:4]]
        link_type = struct.unpack(endian + "I", global_header[20:24])[0]
        if link_type != 1:
            raise ValueError("Only Ethernet (link type 1) PCAP captures are supported.")

        while packets_seen < packet_limit:
            record_header = capture.read(16)
            if not record_header:
                break
            if len(record_header) != 16:
                raise ValueError("Truncated PCAP record header.")
            _, _, captured_length, _ = struct.unpack(endian + "IIII", record_header)
            if captured_length > MAX_CAPTURED_PACKET:
                raise ValueError("PCAP packet exceeds the 16 MiB safety limit.")
            frame = capture.read(captured_length)
            if len(frame) != captured_length:
                raise ValueError("Truncated PCAP packet data.")
            packets_seen += 1
            if len(frame) < 14:
                continue
            ether_type = struct.unpack("!H", frame[12:14])[0]
            if ether_type != 0x0800 or len(frame) < 34:
                continue
            ip = frame[14:]
            if ip[0] >> 4 != 4:
                continue
            header_length = (ip[0] & 0x0F) * 4
            if header_length < 20 or len(ip) < header_length:
                continue
            protocol = ip[9]
            source = socket.inet_ntoa(ip[12:16])
            destination = socket.inet_ntoa(ip[16:20])
            protocol_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol, f"IP-{protocol}")
            counts[protocol_name] += 1
            if protocol in (6, 17) and len(ip) >= header_length + 4:
                source_port, destination_port = struct.unpack("!HH", ip[header_length:header_length + 4])
                flows[f"{source}:{source_port} -> {destination}:{destination_port}"] += 1
    return {
        "packets_read": packets_seen,
        "protocol_counts": dict(counts),
        "top_flows": flows.most_common(20),
    }


def main() -> None:
    parser = authorized_parser("Summarize an authorized local Ethernet PCAP capture (offline only).")
    parser.add_argument("file", type=Path)
    parser.add_argument("--packet-limit", type=int, default=100_000)
    args = parser.parse_args()
    if args.packet_limit < 1:
        parser.error("--packet-limit must be positive")
    try:
        result = analyze_pcap(args.file, args.packet_limit)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Capture analysis failed: {exc}")
    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
