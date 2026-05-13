"""
DonScan — Network Engine Tests

Built by Cysec Don | cysecdon@gmail.com
"""

import pytest
from app.engine.cidr_parser import parse_target
from app.engine.network import AsyncNetworkEngine


class TestCIDRParser:
    """Tests for the CIDR/Target parser."""

    def test_single_ip(self):
        result = parse_target("192.168.1.1")
        assert result == ["192.168.1.1"]

    def test_cidr_24(self):
        result = parse_target("192.168.1.0/24")
        assert len(result) == 254  # .1 through .254

    def test_cidr_32(self):
        result = parse_target("10.0.0.1/32")
        assert result == ["10.0.0.1"]

    def test_ip_range(self):
        result = parse_target("192.168.1.1-5")
        assert len(result) == 5
        assert "192.168.1.1" in result
        assert "192.168.1.5" in result

    def test_hostname(self):
        result = parse_target("example.com")
        assert result == ["example.com"]

    def test_url(self):
        result = parse_target("https://example.com")
        assert result == ["example.com"]

    def test_comma_separated(self):
        result = parse_target("192.168.1.1,192.168.1.2")
        assert len(result) == 2

    def test_empty_target(self):
        result = parse_target("")
        assert result == []

    def test_invalid_target(self):
        result = parse_target("!!!invalid!!!")
        assert result == []


class TestNetworkEngine:
    """Tests for the async network engine."""

    def test_port_spec_parsing(self):
        engine = AsyncNetworkEngine(target="127.0.0.1")
        ports = engine._parse_port_spec("80,443,8080")
        assert 80 in ports
        assert 443 in ports
        assert 8080 in ports

    def test_port_range_parsing(self):
        engine = AsyncNetworkEngine(target="127.0.0.1")
        ports = engine._parse_port_spec("1-10")
        assert len(ports) == 10
        assert 1 in ports
        assert 10 in ports

    def test_quick_scan_ports(self):
        engine = AsyncNetworkEngine(target="127.0.0.1", scan_type="quick")
        ports = engine._resolve_ports()
        assert 80 in ports
        assert 443 in ports
        assert 22 in ports

    def test_web_scan_ports(self):
        engine = AsyncNetworkEngine(target="127.0.0.1", scan_type="web")
        ports = engine._resolve_ports()
        assert 80 in ports
        assert 443 in ports
        assert 8080 in ports
