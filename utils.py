import ipaddress
import json
import socket
from pathlib import Path
from typing import Any, Dict, List


def is_ip_address(value: str) -> bool:
    """Return True if the value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load_targets_from_file(path: str) -> List[str]:
    """Load targets from a file, ignoring comments and blank lines."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Target file not found: {path}")

    targets: List[str] = []
    for line in file_path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if item and not item.startswith("#"):
            targets.append(item)
    return targets


def resolve_domain_to_ips(domain: str) -> List[str]:
    """Resolve a domain name to one or more IP addresses."""
    addresses = set()
    try:
        info = socket.getaddrinfo(domain, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {domain}: {exc}") from exc

    for entry in info:
        sockaddr = entry[4]
        if sockaddr:
            addresses.add(sockaddr[0])

    if not addresses:
        raise ValueError(f"No IP address found for domain: {domain}")

    return sorted(addresses)


def write_json(path: str, data: Any) -> None:
    """Write structured data to a JSON file."""
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def shorten(text: str, width: int = 80) -> str:
    """Shorten a string for table display."""
    if not text:
        return "-"
    if len(text) <= width:
        return text
    return text[: width - 3] + "..."
