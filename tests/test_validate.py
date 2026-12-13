import ipaddress

import pytest

from kls.validate import ValidationError, is_lab_ip, parse_ports, resolve_target


@pytest.mark.parametrize("raw", ["127.0.0.1", "10.0.0.1", "172.31.0.1", "192.168.1.1"])
def test_private_addresses_are_allowed(raw):
    assert is_lab_ip(ipaddress.ip_address(raw))


def test_public_address_is_rejected():
    with pytest.raises(ValidationError, match="Public address"):
        resolve_target("8.8.8.8")


def test_cidr_is_resolved():
    assert resolve_target("192.168.10.0/30") == [
        ipaddress.ip_address("192.168.10.1"),
        ipaddress.ip_address("192.168.10.2"),
    ]


def test_ports_accept_lists_and_ranges():
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("20-22,80") == [20, 21, 22, 80]


@pytest.mark.parametrize("raw", ["0", "65536", "500-100", ""])
def test_invalid_ports_are_rejected(raw):
    with pytest.raises(ValidationError):
        parse_ports(raw)
