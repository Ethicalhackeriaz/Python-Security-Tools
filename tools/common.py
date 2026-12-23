import argparse
import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import Iterable


AUTHORIZED_HELP = "Use only for systems you own or are explicitly authorized to assess."


def authorized_parser(description: str) -> argparse.ArgumentParser:
    return argparse.ArgumentParser(description=f"{description}\n\n{AUTHORIZED_HELP}")


def validate_host(host: str) -> str:
    host = host.strip().rstrip(".")
    if not host:
        raise argparse.ArgumentTypeError("Host cannot be empty.")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise argparse.ArgumentTypeError("Invalid hostname.") from exc
        labels = host.split(".")
        if (
            len(host) > 253
            or any(
                len(label) > 63
                or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                for label in labels
            )
        ):
            raise argparse.ArgumentTypeError("Invalid hostname.")
        return host


def resolve_host(host: str, timeout: float = 3.0) -> list[str]:
    del timeout  # DNS resolution has no portable per-call timeout in the standard library.
    entries = socket.getaddrinfo(host, None)
    return sorted({item[4][0] for item in entries})


def print_json(records: Iterable[dict]) -> None:
    print(json.dumps(list(records), indent=2))


def read_text(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"Input must be an existing file: {path}")
    return path.read_text(encoding="utf-8", errors="replace")
