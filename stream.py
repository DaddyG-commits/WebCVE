# ========================= stream.py ==========================
"""Live terminal HUD for WebCVE using Rich (with graceful fallback).

Upgrades vs. the original:
  - full-screen Live layout (screen=True) — nothing scrolls under the HUD
  - gradient ASCII brand + live clock + uptime
  - live progress bar with spinner and ETA for the exploit suite
  - colored severity badges per exploit
  - live "Activity" tail (last 3 actions)
  - scanner panel with IP, count, and truncated open ports
  - thread-safe updates (lock + refresh)
  - graceful non-rich fallback
"""
import sys
import time
import threading
from typing import Dict, List, Optional

try:
    from rich.console import Console, Group
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
    from rich.text import Text
    from rich.align import Align
    RICH = True
except ImportError:
    RICH = False


# ANSI colors for the non-rich fallback
_ANSI = {
    "reset": "\033[0m", "dim": "\033[2m", "bold": "\033[1m",
    "cyan": "\033[36m", "green": "\033[32m", "yellow": "\033[33m",
    "red": "\033[31m", "magenta": "\033[35m", "blue": "\033[34m",
}


class LiveHUD:
    """Live streaming HUD for a WebCVE run."""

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
        self._activity: List[str] = []
        self._start_ts = time.time()
        self._live = None
        self._console = None
        self._progress = None
        self._task = None
        self._total_exploits = 0
        self._done_exploits = 0
        self._vuln_count = 0

    # ---------- lifecycle ----------
    def start(self):
        if not RICH:
            self._fallback_print(
                f"{_ANSI['dim']}[WebCVE] live HUD requires `pip install rich` "
                f"— falling back to plain progress{_ANSI['reset']}"
            )
            return
        self._console = Console(file=self.stream, force_terminal=True)
        self._layout = self._make_layout()
        self._live = Live(self._layout, console=self._console,
                          refresh_per_second=10, transient=False,
                          screen=True)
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
            self._activity.append(f"{phase}: {detail}")
            self._activity = self._activity[-3:]
        self._refresh()

    def set_total_exploits(self, n: int):
        with self._lock:
            self._total_exploits = n
        self._refresh()

    def log_exploit(self, name: str, status: str, detail: str = ""):
        with self._lock:
            self._exploits.append({"name": name, "status": status,
                                   "detail": detail, "ts": time.time()})
            self._done_exploits = len(self._exploits)
        self._refresh()

    def log_vuln(self, name: str, detail: str = ""):
        with self._lock:
            self._vulns.append({"name": name, "detail": detail})
            self._vuln_count = len(self._vulns)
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
                self._scan_ports = sorted(open_ports)
        self._refresh()

    # ---------- rendering ----------
    def _brand(self) -> str:
        """Compact cyberpunk gradient brand."""
        return "[bold #00ffff]W[/][bold #33ffee]e[/][bold #66ffdd]b[/][bold #99ffcc]C[/][bold #ccffbb]V[/][bold #ffeeaa]E[/]"

    def _make_layout(self) -> "Layout":
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=5),
            Layout(name="body", ratio=1),
            Layout(name="footer", size=5),
        )
        layout["body"].split_row(
            Layout(name="left", ratio=2),
            Layout(name="right", ratio=1),
        )
        return layout

    def _status_badge(self, status: str) -> str:
        return {
            "vulnerable": "[bold white on green]  ✔ VULN  [/]",
            "failed":     "[dim]  ✘ FAIL  [/]",
            "running":    "[bold black on yellow] … RUN   [/]",
            "skipped":    "[dim]  · SKIP  [/]",
        }.get(status, f"[white]{status}[/]")

    def _render(self):
        if not RICH:
            return
        layout = self._layout
        now = time.time()
        elapsed = now - self._start_ts
        clock = time.strftime("%H:%M:%S", time.localtime(now))

        # -------- Header --------
        header_table = Table.grid(expand=True)
        header_table.add_column(justify="left")
        header_table.add_column(justify="center")
        header_table.add_column(justify="right")
        header_table.add_row(
            f"{self._brand()} [dim]»[/] [bold green]{self.target_url}[/]",
            f"[bold yellow]phase[/] [bold white]{self._phase}[/] "
            f"[dim]({self._phase_detail})[/]",
            f"[bold cyan]⏱ {clock}[/]  [dim]uptime[/] [bold]{elapsed:5.1f}s[/]",
        )
        layout["header"].update(
            Panel(header_table, border_style="cyan", padding=(0, 1))
        )

        # -------- Left: exploit results table --------
        table = Table(
            title=f"[bold cyan]Exploit Suite[/]  [dim]({self._done_exploits}/"
                  f"{self._total_exploits or '?'})[/]",
            expand=True, border_style="cyan", header_style="bold cyan",
            show_lines=False, pad_edge=False,
        )
        table.add_column("Exploit", style="bold", no_wrap=True)
        table.add_column("Status", justify="center", no_wrap=True)
        table.add_column("Detail", overflow="fold", style="dim")
        for e in self._exploits[-40:]:
            table.add_row(e["name"], self._status_badge(e["status"]),
                          e.get("detail", ""))
        layout["left"].update(Panel(table, border_style="cyan", padding=(0, 1)))

        # -------- Right: findings --------
        right = Table.grid(padding=(0, 1))
        right.add_column(justify="left", no_wrap=True)
        right.add_column(justify="left", overflow="fold")

        right.add_row("[bold green]▸ Vulnerabilities[/]",
                      f"[bold]{self._vuln_count}[/]")
        for v in self._vulns[-6:]:
            right.add_row(f"  [green]✔[/] {v['name']}", v.get("detail", ""))

        right.add_row("", "")
        right.add_row("[bold yellow]▸ Loot[/]", "")
        if self._loot:
            for k, n in self._loot.items():
                right.add_row(f"  [yellow]{k}[/]", f"[bold]{n}[/]")
        else:
            right.add_row("  [dim]—[/]", "")

        if self._scan_host or self._scan_ip:
            right.add_row("", "")
            right.add_row("[bold magenta]▸ Scanner[/]",
                          f"{self._scan_ip or self._scan_host}")
            if self._scan_ports:
                ports_str = ", ".join(str(p) for p in self._scan_ports[:12])
                if len(self._scan_ports) > 12:
                    ports_str += f" (+{len(self._scan_ports) - 12} more)"
                right.add_row("  [magenta]open[/]", ports_str)
            else:
                right.add_row("  [dim]no ports yet[/]", "")

        right.add_row("", "")
        right.add_row("[bold blue]▸ Activity[/]", "")
        for a in self._activity[-3:]:
            right.add_row("  [dim]·[/]", f"[dim]{a}[/]")

        layout["right"].update(
            Panel(right, title="[bold magenta]Findings[/]",
                  border_style="magenta", padding=(0, 1))
        )

        # -------- Footer: live progress bar --------
        if self._progress is None:
            self._progress = Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[bold cyan]{task.description}"),
                BarColumn(bar_width=None, style="cyan", complete_style="green"),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=self._console,
                transient=False,
            )
            self._task = self._progress.add_task(
                "exploits", total=max(self._total_exploits, 1)
            )
        try:
            self._progress.update(self._task,
                                  completed=self._done_exploits,
                                  total=max(self._total_exploits, 1))
        except Exception:
            pass
        layout["footer"].update(
            Panel(self._progress, border_style="blue", padding=(0, 1))
        )

    def _refresh(self):
        if self._live:
            try:
                self._live.update(self._render())
            except Exception:
                pass

    # ---------- final summary ----------
    def print_summary(self, result: Dict):
        if RICH:
            c = Console(file=self.stream, force_terminal=True)
            c.rule("[bold cyan]WebCVE run complete[/]")
            t = Table(title="[bold]Summary[/]", show_lines=True, border_style="cyan")
            t.add_column("Metric", style="bold")
            t.add_column("Value")
            t.add_row("Target", self.target_url)
            t.add_row("Vulnerabilities found",
                      str(len(result.get("vulnerabilities", []))))
            pe = result.get("post_exploitation", {})
            if pe:
                t.add_row("Post-exploit loot keys", ", ".join(pe.keys()) or "none")
            if "scan" in result:
                s = result["scan"]
                t.add_row("Scan",
                          f"{s.get('ip')}  open={len(s.get('open_ports', []))} "
                          f"ports")
            if "scan_range" in result:
                t.add_row("Range sweep",
                          f"{len(result['scan_range'])} hosts with open ports")
            if "ssh" in result:
                t.add_row("SSH exec",
                          "ok" if result["ssh"].get("executed") else "failed")
            if "rdp_probe" in result:
                rp = result["rdp_probe"]
                t.add_row("RDP probe",
                          "reachable" if rp.get("rdp_reachable") else "unreachable")
            if "rdp_control" in result:
                rc = result["rdp_control"]
                t.add_row("RDP control",
                          "authenticated" if rc.get("authenticated") else "failed")
            if "dns_rebind" in result:
                dr = result["dns_rebind"]
                t.add_row("DNS rebind",
                          "vulnerable" if dr.get("vulnerability") else "no")
            c.print(t)
        else:
            self._fallback_print(
                f"[WebCVE] done: "
                f"{len(result.get('vulnerabilities', []))} vulns"
            )

    def _fallback_print(self, msg: str):
        print(msg, file=self.stream, flush=True)
