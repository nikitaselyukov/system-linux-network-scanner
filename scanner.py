"""Логика сетевого сканера. Окно программы в gui.py."""
from __future__ import annotations

import csv
import errno
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

TIMEOUT = 0.5        # сколько секунд ждать ответа от порта
WORKERS = 100        # сколько проверок идёт одновременно
MAX_HOSTS = 1024     # защита от случайного сканирования огромной сети
ALL_PORTS = range(1, 65536)
PROBE_PORTS = (22, 80, 443, 445)   # по ним ищем узлы, которые не отвечают на ping
ARP_TABLE = Path("/proc/net/arp")


@dataclass
class Port:
    number: int
    service: str
    banner: str = ""


@dataclass
class Host:
    ip: str
    mac: str = ""
    country: str = ""
    isp: str = ""
    ports: list[Port] = field(default_factory=list)


# ---------- Разбор ввода пользователя ----------

def resolve_name(name: str) -> str:
    """'vk.ru' или 'https://vk.ru/page' -> IP-адрес сайта."""
    name = re.sub(r"^\w+://", "", name).split("/")[0].split(":")[0]
    try:
        return socket.gethostbyname(name)
    except OSError:
        raise ValueError(f"Не удалось найти адрес сайта {name}")


def parse_targets(text: str) -> list[str]:
    """'192.168.1.0/30, 10.0.0.1-5, 8.8.8.8, vk.ru' -> список IP-адресов."""
    result: list[str] = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if re.search(r"[A-Za-z]", part):          # буквы, значит это имя сайта
            result.append(resolve_name(part))
        elif "/" in part:
            network = ipaddress.IPv4Network(part, strict=False)
            if network.num_addresses > MAX_HOSTS + 2:
                raise ValueError(f"Слишком большая сеть, максимум {MAX_HOSTS} адресов")
            result += [str(ip) for ip in network.hosts()]
        elif "-" in part:
            first, last = part.split("-", 1)
            if "." not in last:                       # короткая запись 10.0.0.1-5
                last = first.rsplit(".", 1)[0] + "." + last
            start = int(ipaddress.IPv4Address(first))
            end = int(ipaddress.IPv4Address(last))
            if start > end:
                raise ValueError(f"Начало диапазона больше конца: {part}")
            if end - start >= MAX_HOSTS:
                raise ValueError(f"Слишком большой диапазон, максимум {MAX_HOSTS} адресов")
            result += [str(ipaddress.IPv4Address(n)) for n in range(start, end + 1)]
        else:
            result.append(str(ipaddress.IPv4Address(part)))

    result = list(dict.fromkeys(result))              # убираем повторы, сохраняя порядок
    if not result:
        raise ValueError("Не указаны IP-адреса")
    if len(result) > MAX_HOSTS:
        raise ValueError(f"Слишком много адресов, максимум {MAX_HOSTS}")
    return result


def parse_ports(text: str) -> list[int]:
    """'22,80,8000-8002' -> [22, 80, 8000, 8001, 8002]."""
    result: set[int] = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        first, _, last = part.partition("-")
        start, end = int(first), int(last or first)
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"Неверный порт: {part}")
        result.update(range(start, end + 1))
    if not result:
        raise ValueError("Не указаны порты")
    return sorted(result)


# ---------- Сканирование ----------

def is_alive(ip: str) -> bool:
    """Узел включён, если ответил на ping или на попытку подключения."""
    try:
        ping = subprocess.run(["ping", "-c", "1", ip], timeout=1.5,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if ping.returncode == 0:
            return True
    except (OSError, subprocess.TimeoutExpired):
        pass

    for port in PROBE_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            # ECONNREFUSED: порт закрыт, но отказ прислал живой узел
            if sock.connect_ex((ip, port)) in (0, errno.ECONNREFUSED):
                return True
    return False


def scan_port(ip: str, port: int) -> str | None:
    """None, если порт закрыт. Если открыт, возвращает ответ сервиса (может быть пустым)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        if sock.connect_ex((ip, port)) != 0:
            return None
        # На Linux сокет к 127.0.0.1 может случайно подключиться сам к себе
        if sock.getsockname() == sock.getpeername():
            return None
        return read_banner(sock)


def read_banner(sock: socket.socket) -> str:
    """Одни сервисы (SSH, FTP) представляются сами, HTTP ждёт запроса."""
    data = b""
    try:
        data = sock.recv(256)
    except socket.timeout:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(256)
        except OSError:
            pass
    except OSError:
        pass
    lines = data.decode("utf-8", errors="replace").splitlines()
    first = lines[0] if lines else ""
    return "".join(ch for ch in first if ch.isprintable())[:80]


def detect_service(port: int, banner: str) -> str:
    """Сначала смотрим на ответ сервиса, потом на стандартный номер порта."""
    if banner.startswith("SSH-"):
        return "ssh"
    if banner.startswith("HTTP/"):
        # На порту 443 сервер отвечает ошибкой на обычный запрос, но сервис там https
        return "https" if port in (443, 8443) else "http"
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


# ---------- Информация об узле ----------

def get_mac(ip: str) -> str:
    """MAC виден только у узлов своей подсети."""
    try:
        for line in ARP_TABLE.read_text().splitlines()[1:]:
            columns = line.split()
            if columns[0] == ip and columns[3] != "00:00:00:00:00:00":
                return columns[3]
    except OSError:
        pass

    # Если в таблице ядра пусто, спрашиваем сами через Scapy. Для этого нужен root.
    if os.geteuid() == 0 and ipaddress.ip_address(ip).is_private:
        try:
            from scapy.all import getmacbyip
            return getmacbyip(ip) or ""
        except Exception:
            pass
    return ""


def get_location(ip: str) -> tuple[str, str]:
    """Страна и провайдер. У локальных адресов их нет."""
    if not ipaddress.ip_address(ip).is_global:
        return "", ""
    url = f"http://ip-api.com/json/{ip}?fields=country,isp"
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            data = json.load(response)
        return data.get("country", ""), data.get("isp", "")
    except (OSError, ValueError):
        return "", ""


# ---------- Главная функция ----------

def scan(targets, ports, stop: threading.Event, on_host, on_status, use_location=True) -> None:
    """Ищет живые узлы и проверяет их порты. Готовые узлы отдаёт в on_host."""
    with ThreadPoolExecutor(WORKERS) as pool:
        on_status(f"Поиск узлов: {len(targets)} адресов")
        answers = pool.map(lambda ip: not stop.is_set() and is_alive(ip), targets)
        alive = [ip for ip, ok in zip(targets, answers) if ok]

        for number, ip in enumerate(alive, 1):
            if stop.is_set():
                return
            on_status(f"Сканирование {ip} ({number} из {len(alive)})")
            host = Host(ip, mac=get_mac(ip))
            if use_location:
                host.country, host.isp = get_location(ip)

            banners = pool.map(lambda p: None if stop.is_set() else scan_port(ip, p), ports)
            for port, banner in zip(ports, banners):
                if banner is not None:
                    host.ports.append(Port(port, detect_service(port, banner), banner))
            on_host(host)


# ---------- Анализ и сохранение ----------

def to_rows(hosts: list[Host]) -> list[dict]:
    """Одна строка на каждый открытый порт. Узел без открытых портов тоже получает строку."""
    rows = []
    for host in hosts:
        for port in host.ports or [Port(0, "")]:
            rows.append({
                "ip": host.ip, "port": port.number or "", "service": port.service,
                "banner": port.banner, "mac": host.mac,
                "country": host.country, "isp": host.isp,
            })
    return rows


def filter_rows(rows: list[dict], text: str) -> list[dict]:
    text = text.strip().lower()
    return [row for row in rows if any(text in str(value).lower() for value in row.values())]


def sort_rows(rows: list[dict], column: str, reverse: bool = False) -> list[dict]:
    def key(row):
        if column == "ip":
            return int(ipaddress.ip_address(row["ip"]))   # иначе .10 окажется раньше .2
        if column == "port":
            return row["port"] or 0
        return str(row[column]).lower()
    return sorted(rows, key=key, reverse=reverse)


def get_stats(hosts: list[Host]) -> dict:
    ports = [port for host in hosts for port in host.ports]
    return {
        "hosts": len(hosts),
        "open_ports": len(ports),
        "services": len({port.service for port in ports if port.service != "unknown"}),
    }


def save_results(hosts: list[Host], filename: str) -> None:
    """Формат выбирается по расширению: .csv или .json."""
    if filename.lower().endswith(".csv"):
        with open(filename, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file, ["ip", "port", "service", "banner", "mac", "country", "isp"])
            writer.writeheader()
            writer.writerows(to_rows(hosts))
    else:
        with open(filename, "w", encoding="utf-8") as file:
            json.dump([asdict(host) for host in hosts], file, ensure_ascii=False, indent=2)
