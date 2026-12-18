"""Окно сетевого сканера."""
from __future__ import annotations

import logging
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import scanner

LOG_FILE = Path.home() / ".netscanner.log"

COLUMNS = {
    "ip": ("IP-адрес", 120), "port": ("Порт", 60), "service": ("Сервис", 110),
    "banner": ("Ответ сервиса", 260), "mac": ("MAC-адрес", 140),
    "country": ("Страна", 120), "isp": ("Провайдер", 180),
}


class ScannerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Сетевой сканер")
        self.root.geometry("1100x600")

        self.hosts: list[scanner.Host] = []
        self.events: queue.Queue = queue.Queue()   # сообщения от потока сканирования
        self.stop_event = threading.Event()
        self.sort_column = "ip"
        self.sort_reverse = False

        self._build_ui()
        self._process_events()

    def _build_ui(self) -> None:
        form = ttk.Frame(self.root)
        form.pack(fill=tk.X, padx=10, pady=8)

        self.targets_var = tk.StringVar(value="127.0.0.1")
        self.ports_var = tk.StringVar(value="1-1024")
        self.all_ports_var = tk.BooleanVar(value=False)
        self.location_var = tk.BooleanVar(value=True)
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._refresh_table())

        ttk.Label(form, text="IP-адреса:").grid(row=0, column=0, sticky="w")
        ttk.Entry(form, textvariable=self.targets_var, width=40).grid(row=0, column=1, padx=6, pady=3)
        ttk.Label(form, text="Порты:").grid(row=1, column=0, sticky="w")
        self.ports_entry = ttk.Entry(form, textvariable=self.ports_var, width=40)
        self.ports_entry.grid(row=1, column=1, padx=6, pady=3)
        ttk.Checkbutton(form, text="Все порты (1-65535)", variable=self.all_ports_var,
                        command=self._toggle_ports).grid(row=1, column=2, sticky="w")
        ttk.Checkbutton(form, text="Страна и провайдер (через ip-api.com)",
                        variable=self.location_var).grid(row=0, column=2, sticky="w")

        buttons = ttk.Frame(self.root)
        buttons.pack(fill=tk.X, padx=10)
        self.start_btn = ttk.Button(buttons, text="Сканировать", command=self.start_scan)
        self.stop_btn = ttk.Button(buttons, text="Остановить", command=self.stop_event.set,
                                   state=tk.DISABLED)
        self.save_btn = ttk.Button(buttons, text="Сохранить", command=self.save)
        for button in (self.start_btn, self.stop_btn, self.save_btn):
            button.pack(side=tk.LEFT, padx=(0, 6))
        ttk.Entry(buttons, textvariable=self.filter_var, width=30).pack(side=tk.RIGHT)
        ttk.Label(buttons, text="Фильтр:").pack(side=tk.RIGHT, padx=6)

        self.status_var = tk.StringVar(value="Готов к работе")
        self.stats_var = tk.StringVar()
        ttk.Label(self.root, textvariable=self.status_var).pack(side=tk.BOTTOM, anchor="w", padx=10, pady=(0, 8))
        ttk.Label(self.root, textvariable=self.stats_var).pack(side=tk.BOTTOM, anchor="w", padx=10)

        frame = ttk.Frame(self.root)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=8)
        self.table = ttk.Treeview(frame, columns=list(COLUMNS), show="headings")
        for name, (title, width) in COLUMNS.items():
            self.table.heading(name, text=title, command=lambda n=name: self._sort_by(n))
            self.table.column(name, width=width)
        scroll = ttk.Scrollbar(frame, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.table.pack(fill=tk.BOTH, expand=True)
        self._refresh_table()

    def _toggle_ports(self) -> None:
        self.ports_entry.configure(state=tk.DISABLED if self.all_ports_var.get() else tk.NORMAL)

    def start_scan(self) -> None:
        try:
            targets = scanner.parse_targets(self.targets_var.get())
            ports = scanner.ALL_PORTS if self.all_ports_var.get() else scanner.parse_ports(self.ports_var.get())
        except ValueError as error:
            messagebox.showerror("Ошибка ввода", str(error))
            return

        self.hosts = []
        self._refresh_table()
        self.stop_event.clear()
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        logging.info("Старт: %s, портов: %d", self.targets_var.get(), len(ports))
        threading.Thread(target=self._scan_thread, daemon=True,
                         args=(targets, ports, self.location_var.get())).start()

    def _scan_thread(self, targets, ports, use_location) -> None:
        """Работает в отдельном потоке, поэтому окно не трогает, а только пишет в очередь."""
        try:
            scanner.scan(targets, ports, self.stop_event, use_location=use_location,
                         on_host=lambda host: self.events.put(("host", host)),
                         on_status=lambda text: self.events.put(("status", text)))
            text = "Остановлено" if self.stop_event.is_set() else "Сканирование завершено"
        except Exception as error:
            logging.exception("Ошибка сканирования")
            text = f"Ошибка: {error}"
        self.events.put(("done", text))

    def _process_events(self) -> None:
        """Каждые 100 мс забирает сообщения из очереди и обновляет окно."""
        while not self.events.empty():
            kind, value = self.events.get()
            if kind == "host":
                self.hosts.append(value)
                self._refresh_table()
            else:
                self.status_var.set(value)
            if kind == "done":
                self.start_btn.configure(state=tk.NORMAL)
                self.stop_btn.configure(state=tk.DISABLED)
                logging.info("%s: %s", value, scanner.get_stats(self.hosts))
        self.root.after(100, self._process_events)

    def _sort_by(self, column: str) -> None:
        self.sort_reverse = not self.sort_reverse if column == self.sort_column else False
        self.sort_column = column
        self._refresh_table()

    def _refresh_table(self) -> None:
        rows = scanner.filter_rows(scanner.to_rows(self.hosts), self.filter_var.get())
        self.table.delete(*self.table.get_children())
        for row in scanner.sort_rows(rows, self.sort_column, self.sort_reverse):
            self.table.insert("", tk.END, values=[row[name] for name in COLUMNS])
        stats = scanner.get_stats(self.hosts)
        self.stats_var.set(f"Узлов: {stats['hosts']}   Открытых портов: {stats['open_ports']}   "
                           f"Разных сервисов: {stats['services']}")

    def save(self) -> None:
        if not self.hosts:
            messagebox.showinfo("Сохранение", "Пока нечего сохранять")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON", "*.json"), ("CSV", "*.csv")])
        if not filename:
            return
        try:
            scanner.save_results(self.hosts, filename)
            self.status_var.set(f"Сохранено: {filename}")
        except OSError as error:
            messagebox.showerror("Ошибка сохранения", str(error))


def main() -> None:
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    root = tk.Tk()
    ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
