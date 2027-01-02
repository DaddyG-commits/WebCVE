# ========================= stream.py ==========================
"""Live terminal HUD for WebCVE using Rich (with graceful fallback)."""
import sys
import time
import threading
from typing import Dict, List, Optional

try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.text import Text
    RICH = True
except ImportError:
    RICH = False


class LiveHUD:
    """Live streaming HUD for a WebCVE run.

    Usage:
        hud = LiveHUD(target_url)
        hud.start()
        hud.set_phase("probe", "Probing target")
        hud.log_exploit("Log4jExploiter", "failed", detail="no signature")
        hud.log_exploit("Spring4ShellExploiter", "vulnerable", detail="spring4shell_rce")
        hud.add_loot("credentials", 3)
        hud.set_scanner(ip="1.2.3.4", open_ports=[80, 443])
        hud.stop()
        hud.print_summary(final_result_dict)
    """

    def __init__(self, target_url: str, stream=None):
        self.target_url = target_url
        self.stream = stream or sys.stderr
        self._lock = threading.Lock()
        self._phase = "starting"
        self._phase_detail = ""
        self._exploits: List[Dict] = []
        self._vulns: List[Dict] = []
        self._loot: Dict[str, int] = {}
        self._scan_host: Optional[str] = None
        self._scan_ip: Optional[str] = None
        self._scan_ports: List[int] = []
        self._start_ts = time.time()
        self._live = None
        self._console = None
        self._progress = None
        self._task = None
        self._total_exploits = 0
        self._done_exploits = 0

    # ---------- lifecycle ----------
    def start(self):
        if not RICH:
            self._fallback_print("[WebCVE] live HUD requires `pip install rich`")
            return
        self._console = Console(file=self.stream, force_terminal=True)
        self._layout = self._make_layout()
        self._live = Live(self._layout, console=self._console,
                          refresh_per_second=8, transient=False,
                          screen=False)
        self._live.start()

    def stop(self):
        if self._live:
            try:
                self._live.stop()
            except Exception:
                pass
            self._live = None

    # ---------- updates ----------
    def set_phase(self, phase: str, detail: str = ""):
        with self._lock:
            self._phase = phase
            self._phase_detail = detail
        self._refresh()

    def set_total_exploits(self, n: int):
        with self._lock:
            self._total_exploits = n
        self._refresh()

    def log_exploit(self, name: str, status: str, detail: str = ""):
        with self._lock:
            self._exploits.append({"name": name, "status": status, "detail": detail})
            self._done_exploits = len(self._exploits)
        self._refresh()

    def log_vuln(self, name: str, detail: str = ""):
        with self._lock:
            self._vulns.append({"name": name, "detail": detail})
        self._refresh()

    def add_loot(self, key: str, n: int):
        with self._lock:
            self._loot[key] = self._loot.get(key, 0) + n
        self._refresh()

    def set_scanner(self, ip: Optional[str] = None,
                    open_ports: Optional[List[int]] = None,
                    host: Optional[str] = None):
        with self._lock:
            if host is not None:
                self._scan_host = host
            if ip is not None:
                self._scan_ip = ip
            if open_ports is not None:
                self._scan_ports = list(open_ports)
        self._refresh()

    # ---------- rendering ----------
    def _make_layout(self) -> "Layout":
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body", ratio=1),
            Layout(name="footer", size=5),
        )
        layout["body"].split_row(
            Layout(name="left", ratio=2),
            Layout(name="right", ratio=1),
        )
        return layout

    def _render(self):
        if not RICH:
            return
        layout = self._layout
        # Header
        elapsed = time.time() - self._start_ts
        header = Panel(
            Text.from_markup(
                f"[bold cyan]WebCVE[/] [white]»[/] [green]{self.target_url}[/] "
                f"[white]»[/] [yellow]phase:[/] [bold]{self._phase}[/] "
                f"[dim]({self._phase_detail})[/]  "
                f"[white]t+{elapsed:5.1f}s[/]"
            ),
            style="bold blue",
        )
        layout["header"].update(header)

        # Left: exploit results table
        table = Table(title="Exploit Suite", expand=True, border_style="cyan")
        table.add_column("Exploit", style="bold")
        table.add_column("Status", justify="center")
        table.add_column("Detail", overflow="fold")
        for e in self._exploits[-30:]:
            status = e["status"]
            color = {"vulnerable": "green", "failed": "red",
                     "skipped": "dim", "running": "yellow"}.get(status, "white")
            table.add_row(e["name"], f"[{color}]{status}[/]", e.get("detail", ""))
        layout["left"].update(table)

        # Right: vulns + loot + scan
        right = Table.grid(padding=(0, 1))
        right.add_column(justify="left")
        right.add_column(justify="left")
        right.add_row("[bold green]Vulnerabilities[/]", f"{len(self._vulns)}")
        for v in self._vulns[-5:]:
            right.add_row(f"  [green]✓[/] {v['name']}", v.get("detail", ""))
        right.add_row("", "")
        right.add_row("[bold yellow]Loot[/]", "")
        for k, n in self._loot.items():
            right.add_row(f"  [yellow]{k}[/]", str(n))
        if self._scan_host or self._scan_ip:
            right.add_row("", "")
            right.add_row("[bold magenta]Scanner[/]",
                          f"{self._scan_ip or self._scan_host}")
            if self._scan_ports:
                right.add_row("  open ports", str(self._scan_ports))
        layout["right"].update(Panel(right, title="Findings", border_style="magenta"))

        # Footer: progress bar
        footer_table = Table.grid(expand=True)
        footer_table.add_column(justify="left")
        footer_table.add_column(justify="right")
        footer_table.add_row(
            f"[bold]Progress[/]: {self._done_exploits}/{self._total_exploits or '?'}",
            f"[dim]log: webcve.log[/]"
        )
        layout["footer"].update(Panel(footer_table, border_style="blue"))

    def _refresh(self):
        if self._live:
            self._live.update(self._render())

    # ---------- final summary (plain / rich) ----------
    def print_summary(self, result: Dict):
        """Print a final human-readable summary to stderr after the run."""
        if RICH:
            c = Console(file=self.stream, force_terminal=True)
            c.rule("[bold cyan]WebCVE run complete[/]")
            t = Table(title="Summary", show_lines=True)
            t.add_column("Metric")
            t.add_column("Value")
            t.add_row("Target", self.target_url)
            t.add_row("Vulnerabilities found",
                      str(len(result.get("vulnerabilities", []))))
            pe = result.get("post_exploitation", {})
            if pe:
                t.add_row("Post-exploit loot keys", ", ".join(pe.keys()) or "none")
            if "scan" in result:
                s = result["scan"]
                t.add_row("Scan", f"{s.get('ip')} open={s.get('open_ports')}")
            c.print(t)
        else:
            self._fallback_print(f"[WebCVE] done: "
                                 f"{len(result.get('vulnerabilities', []))} vulns")

    def _fallback_print(self, msg: str):
        print(msg, file=self.stream, flush=True)
