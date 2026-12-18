#!/bin/bash
# Установка на CachyOS / Arch Linux. Запуск: sudo ./extras/install.sh
set -e
cd "$(dirname "$0")/.."   # корень проекта

if [ "$EUID" -ne 0 ]; then
    echo "Запустите через sudo: sudo ./extras/install.sh"
    exit 1
fi

pacman -S --needed python tk python-scapy python-pytest iputils

install -d /opt/netscanner
install -m 644 scanner.py gui.py /opt/netscanner/

cat > /usr/local/bin/netscanner <<'LAUNCHER'
#!/bin/sh
exec /usr/bin/python3 /opt/netscanner/gui.py "$@"
LAUNCHER
chmod 755 /usr/local/bin/netscanner

echo "Готово. Запуск: netscanner"
