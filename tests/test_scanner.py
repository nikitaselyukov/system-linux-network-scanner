import csv
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import scanner
from scanner import Host, Port


@pytest.fixture
def ssh_server():
    """Маленький локальный сервер, который отвечает как SSH."""
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                client, _ = server.accept()
                with client:
                    client.sendall(b"SSH-2.0-Test\r\n")
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        yield sock.getsockname()[1]   # порт занят, но его никто не слушает


@pytest.fixture
def hosts():
    return [
        Host("10.0.0.10", mac="aa:bb:cc:dd:ee:ff", ports=[Port(80, "http"), Port(22, "ssh")]),
        Host("10.0.0.2"),
    ]


@pytest.mark.parametrize("text, expected", [
    ("8.8.8.8", ["8.8.8.8"]),
    ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
    ("10.0.0.1-3", ["10.0.0.1", "10.0.0.2", "10.0.0.3"]),
    ("10.0.0.255-10.0.1.1", ["10.0.0.255", "10.0.1.0", "10.0.1.1"]),
    ("10.0.0.1, 10.0.0.1", ["10.0.0.1"]),
])
def test_parse_targets(text, expected):
    assert scanner.parse_targets(text) == expected


def test_parse_site_names(monkeypatch):
    monkeypatch.setattr(scanner.socket, "gethostbyname", lambda name: {"vk.ru": "87.240.0.1"}[name])
    assert scanner.parse_targets("vk.ru") == ["87.240.0.1"]
    assert scanner.parse_targets("https://vk.ru/feed, 10.0.0.1") == ["87.240.0.1", "10.0.0.1"]


def test_unknown_site_name():
    with pytest.raises(ValueError):
        scanner.parse_targets("no-such-site.invalid")


@pytest.mark.parametrize("text", ["", "abc", "10.0.0.300", "10.0.0.5-1", "10.0.0.0/8"])
def test_parse_targets_errors(text):
    with pytest.raises(ValueError):
        scanner.parse_targets(text)


def test_parse_ports():
    assert scanner.parse_ports("80, 22, 8000-8002") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("text", ["", "0", "65536", "90-80", "http"])
def test_parse_ports_errors(text):
    with pytest.raises(ValueError):
        scanner.parse_ports(text)


def test_open_and_closed_port(ssh_server, closed_port):
    assert scanner.scan_port("127.0.0.1", ssh_server) == "SSH-2.0-Test"
    assert scanner.scan_port("127.0.0.1", closed_port) is None


def test_detect_service():
    assert scanner.detect_service(50000, "SSH-2.0-OpenSSH") == "ssh"
    assert scanner.detect_service(50000, "HTTP/1.1 200 OK") == "http"
    assert scanner.detect_service(443, "") == "https"
    assert scanner.detect_service(443, "HTTP/1.1 400 Bad Request") == "https"


def test_full_scan(ssh_server, closed_port):
    found = []
    scanner.scan(["127.0.0.1"], [ssh_server, closed_port], threading.Event(),
                 on_host=found.append, on_status=lambda text: None)
    assert [port.number for port in found[0].ports] == [ssh_server]
    assert found[0].ports[0].service == "ssh"


def test_stopped_scan_finds_nothing(ssh_server):
    stop = threading.Event()
    stop.set()
    found = []
    scanner.scan(["127.0.0.1"], [ssh_server], stop, found.append, lambda text: None)
    assert found == []


def test_get_mac(tmp_path, monkeypatch):
    table = tmp_path / "arp"
    table.write_text(
        "IP address  HW type  Flags  HW address  Mask  Device\n"
        "10.0.0.1  0x1  0x2  aa:bb:cc:dd:ee:ff  *  eth0\n"
        "10.0.0.2  0x1  0x0  00:00:00:00:00:00  *  eth0\n")
    monkeypatch.setattr(scanner, "ARP_TABLE", table)
    monkeypatch.setattr(scanner.os, "geteuid", lambda: 1000)
    assert scanner.get_mac("10.0.0.1") == "aa:bb:cc:dd:ee:ff"
    assert scanner.get_mac("10.0.0.2") == ""


def test_local_address_has_no_location():
    assert scanner.get_location("192.168.1.1") == ("", "")


def test_filter_sort_stats(hosts):
    rows = scanner.to_rows(hosts)
    assert len(rows) == 3
    assert [row["port"] for row in scanner.filter_rows(rows, "SSH")] == [22]
    assert scanner.sort_rows(rows, "ip")[0]["ip"] == "10.0.0.2"
    assert [row["port"] for row in scanner.sort_rows(rows, "port")] == ["", 22, 80]
    assert scanner.get_stats(hosts) == {"hosts": 2, "open_ports": 2, "services": 2}


def test_save(hosts, tmp_path):
    scanner.save_results(hosts, str(tmp_path / "r.json"))
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data[0]["ports"][0]["number"] == 80

    scanner.save_results(hosts, str(tmp_path / "r.csv"))
    with open(tmp_path / "r.csv", encoding="utf-8") as file:
        assert len(list(csv.DictReader(file))) == 3
