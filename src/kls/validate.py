import ipaddress
import socket


PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


class ValidationError(ValueError):
    pass


def is_lab_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        return address.is_loopback or address.is_private
    return any(address in network for network in PRIVATE_NETWORKS)


def resolve_target(target: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    target = target.strip()
    if not target:
        raise ValidationError("Target cannot be empty")

    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        network = None

    if network is not None:
        if network.num_addresses > 4096:
            raise ValidationError("CIDR may contain at most 4096 addresses")
        addresses = list(network.hosts()) if network.num_addresses > 2 else list(network)
        if not addresses:
            raise ValidationError("CIDR contains no usable addresses")
        for address in addresses:
            if not is_lab_ip(address):
                raise ValidationError(f"Public address is not allowed: {address}")
        return addresses

    try:
        address = ipaddress.ip_address(target)
        if not is_lab_ip(address):
            raise ValidationError(f"Public address is not allowed: {address}")
        return [address]
    except ValueError:
        pass

    try:
        records = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValidationError(f"Cannot resolve hostname '{target}': {exc}") from exc

    addresses = []
    for family, _, _, _, sockaddr in records:
        raw = sockaddr[0]
        address = ipaddress.ip_address(raw)
        if family in (socket.AF_INET, socket.AF_INET6) and is_lab_ip(address):
            if address not in addresses:
                addresses.append(address)
    if not addresses:
        raise ValidationError(f"Hostname '{target}' did not resolve to a lab address")
    return addresses


def parse_ports(value: str) -> list[int]:
    ports = set()
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        if "-" in item:
            try:
                start_text, end_text = item.split("-", 1)
                start, end = int(start_text), int(end_text)
            except (TypeError, ValueError) as exc:
                raise ValidationError(f"Invalid port range: {item}") from exc
            if not 1 <= start <= end <= 65535:
                raise ValidationError(f"Invalid port range: {item}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(item)
            except (TypeError, ValueError) as exc:
                raise ValidationError(f"Invalid port: {item}") from exc
            if not 1 <= port <= 65535:
                raise ValidationError(f"Invalid port: {port}")
            ports.add(port)
    if not ports:
        raise ValidationError("At least one port is required")
    if len(ports) > 1024:
        raise ValidationError("At most 1024 unique ports may be scanned")
    return sorted(ports)
