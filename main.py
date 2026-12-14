import asyncio
import os
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from core.exporter import export_findings
from core.models import FindingStatus, OSINTFinding
from modules.domain_recon import scan_domain_or_ip
from modules.email_intel import scan_email
from modules.file_forensics import scan_file
from modules.username_recon import scan_username

console = Console()

BANNER = r"""
[bold green]
  _                _        _  __     _ _ 
 | |    __ _  ___ / \   ___| |/ /__ _| (_)
 | |   / _` |/ __/ _ \ / __| ' // _` | | |
 | |__| (_| | (_/ ___ \ (__| . \ (_| | | |
 |_____\__,_|\___/_/   \_\___|_|\_\__,_|_|_|
[/bold green]
[dim]All-in-One Modular OSINT Intelligence Toolkit[/dim]
"""


def clear_screen() -> None:
    """Membersihkan layar terminal secara konsisten di Windows maupun Linux/macOS."""
    os.system("cls" if os.name == "nt" else "clear")
    console.clear()


def show_banner() -> None:
    clear_screen()
    console.print(Panel.fit(BANNER, border_style="green"))


def render_findings_table(title: str, findings: list[OSINTFinding]) -> None:
    table = Table(title=title, show_lines=True)
    table.add_column("Source / Platform", style="cyan", no_wrap=True)
    table.add_column("Status", style="bold", no_wrap=True)
    table.add_column("Detail / Summary")
    table.add_column("URL / Info")

    for item in findings:
        status_color = {
            FindingStatus.FOUND: "green",
            FindingStatus.NOT_FOUND: "dim",
            FindingStatus.UNKNOWN: "yellow",
            FindingStatus.ERROR: "red",
        }.get(item.status, "white")

        table.add_row(
            item.source,
            f"[{status_color}]{item.status.value}[/{status_color}]",
            item.summary or "-",
            item.url or "-",
        )

    console.print(table)


def post_scan_actions(findings: list[OSINTFinding], module_prefix: str) -> str:
    """
    Menangani aksi setelah hasil keluar:
    - Export ke JSON / CSV
    - Scan ulang dengan target lain ('again')
    - Kembali ke main menu ('menu')
    """
    last_message: str | None = None

    while True:
        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        render_findings_table(f"Ringkasan Hasil ({module_prefix})", findings)

        if last_message:
            console.print(f"\n{last_message}")
            last_message = None

        console.print("\n[bold cyan]Aksi Lanjutan:[/bold cyan]")
        console.print("  [1] Export hasil ke JSON")
        console.print("  [2] Export hasil ke CSV")
        console.print("  [3] Scan ulang dengan target lain")
        console.print("  [0] Kembali ke Main Menu")

        action = Prompt.ask("Pilih aksi", choices=["1", "2", "3", "0"], default="0")

        if action == "1":
            saved_path = export_findings(findings, fmt="json", prefix=module_prefix)
            last_message = f"[bold green]✔ Berhasil disimpan ke:[/bold green] {saved_path}"
        elif action == "2":
            saved_path = export_findings(findings, fmt="csv", prefix=module_prefix)
            last_message = f"[bold green]✔ Berhasil disimpan ke:[/bold green] {saved_path}"
        elif action == "3":
            clear_screen()
            return "again"
        elif action == "0":
            clear_screen()
            return "menu"


def handle_username_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 1: Username & Social Footprint[/bold yellow]\n")
        target = Prompt.ask("Masukkan target username (atau ketik [bold]0[/bold] untuk batal)").strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        only_found = Confirm.ask("Tampilkan hanya akun yang ditemukan (FOUND)?", default=False)

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Melacak jejak '{target}' di berbagai platform...[/bold green]"):
            findings = asyncio.run(scan_username(target, concurrency=10))

        display_data = (
            [f for f in findings if f.status == FindingStatus.FOUND]
            if only_found
            else findings
        )

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        if not display_data:
            console.print(f"\n[yellow]Tidak ada akun ditemukan untuk '{target}'.[/yellow]")
        else:
            console.print()
            render_findings_table(f"Hasil OSINT Username: {target}", display_data)

        next_step = post_scan_actions(findings, module_prefix=f"username_{target}")
        if next_step == "menu":
            return

def handle_domain_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 2: Domain & Network Recon[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan target domain atau IP (contoh: example.com atau 8.8.8.8, [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Memetakan infrastruktur '{target}'...[/bold green]"):
            findings = asyncio.run(scan_domain_or_ip(target))

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        console.print()
        render_findings_table(f"Hasil Recon Domain / IP: {target}", findings)

        next_step = post_scan_actions(findings, module_prefix=f"domain_{target}")
        if next_step == "menu":
            return
        
def handle_email_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 3: Email & Breach Intelligence[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan target email (atau ketik [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Menganalisis email '{target}'...[/bold green]"):
            findings = asyncio.run(scan_email(target))

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        console.print()
        render_findings_table(f"Hasil Intelijen Email: {target}", findings)

        next_step = post_scan_actions(findings, module_prefix=f"email_{target}")
        if next_step == "menu":
            return
        
def handle_file_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 4: Metadata & File Forensics[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan path file target (gambar/PDF/dokumen, [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Menganalisis metadata & hash file '{target}'...[/bold green]"):
            findings = asyncio.run(scan_file(target))

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        console.print()
        render_findings_table(f"Hasil Forensik File: {target}", findings)

        safe_prefix = Path(target.strip().strip('"').strip("'")).stem or "file"
        next_step = post_scan_actions(findings, module_prefix=f"file_{safe_prefix}")
        if next_step == "menu":
            return

def main_menu() -> None:
    while True:
        show_banner()
        console.print("[bold white]Pilih Modul Investigasi:[/bold white]")
        console.print("  [1] Username & Social Footprint")
        console.print("  [2] Domain & Network Recon")
        console.print("  [3] Email & Breach Intelligence")
        console.print("  [4] Metadata & File Forensics")
        console.print("  [0] Keluar")

        choice = Prompt.ask("\nMasukkan pilihan", choices=["1", "2", "3", "4", "0"], default="1")

        if choice == "1":
            handle_username_menu()
        elif choice == "2":
            handle_domain_menu()
        elif choice == "3":
            handle_email_menu()
        elif choice == "4":
            handle_file_menu()
        elif choice == "0":
            clear_screen()
            console.print("\n[bold green]Terima kasih telah menggunakan LacakKali.[/bold green]")
            break


if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        clear_screen()
        console.print("\n[bold red]Program dihentikan oleh pengguna.[/bold red]")