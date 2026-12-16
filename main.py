import asyncio
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from core.exporter import export_findings
from core.models import FindingStatus, OSINTFinding

from modules.domain_recon import scan_domain
from modules.email_intel import scan_email
from modules.file_forensics import scan_file
from modules.ip_recon import scan_ip_address
from modules.phone_recon import scan_phone_number, scan_phone_file
from modules.username_recon import scan_username

console = Console()

BANNER = """[bold green]
  ██╗      █████╗  ██████╗ █████╗ ██╗  ██╗██╗  ██╗ █████╗ ██╗     ██╗
  ██║     ██╔══██╗██╔════╝██╔══██╗██║ ██╔╝██║ ██╔╝██╔══██╗██║     ██║
  ██║     ███████║██║     ███████║█████╔╝ █████╔╝ ███████║██║     ██║
  ██║     ██╔══██║██║     ██╔══██║██╔═██╗ ██╔═██╗ ██╔══██║██║     ██║
  ███████╗██║  ██║╚██████╗██║  ██║██║  ██╗██║  ██╗██║  ██║███████╗██║
  ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝
[/bold green]
[dim white]          Modular OSINT & Digital Forensics CLI Toolkit[/dim white]"""

STATUS_STYLES: dict[FindingStatus, str] = {
    FindingStatus.FOUND: "bold green",
    FindingStatus.NOT_FOUND: "dim red",
    FindingStatus.UNKNOWN: "bold yellow",
    FindingStatus.ERROR: "bold red",
}


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def show_banner() -> None:
    clear_screen()
    console.print(Panel.fit(BANNER, border_style="green"))
    console.print()


def render_findings_table(title: str, findings: list[OSINTFinding]) -> None:
    table = Table(title=title, expand=True, border_style="green")
    table.add_column("No", style="dim", width=4, justify="right")
    table.add_column("Source", style="bold cyan", width=20)
    table.add_column("Status", width=12)
    table.add_column("URL / Target", style="blue", overflow="fold")
    table.add_column("Detail / Summary", style="white", overflow="fold")

    for idx, item in enumerate(findings, start=1):
        style = STATUS_STYLES.get(item.status, "white")
        status_label = f"[{style}]{item.status.value}[/{style}]"
        url_or_target = item.url or item.target or "-"
        summary_text = item.summary or item.title or "-"

        table.add_row(
            str(idx),
            item.source,
            status_label,
            url_or_target,
            summary_text,
        )

    console.print(table)


def post_scan_actions(
    findings: list[OSINTFinding],
    module_prefix: str,
    table_title: str | None = None,
    export_findings_list: list[OSINTFinding] | None = None,
) -> str:
    """
    Menangani aksi setelah hasil keluar:
    - Export ke JSON / CSV
    - Scan ulang dengan target lain ('again')
    - Kembali ke main menu ('menu')
    """
    last_message: str | None = None
    title = table_title or f"Ringkasan Hasil ({module_prefix})"
    data_to_export = export_findings_list if export_findings_list is not None else findings

    while True:
        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))

        if not findings:
            console.print("\n[yellow]Tidak ada data untuk ditampilkan sesuai filter.[/yellow]")
        else:
            console.print()
            render_findings_table(title, findings)

        if last_message:
            console.print(f"\n{last_message}")
            last_message = None

        console.print("\n[bold cyan]Aksi Lanjutan:[/bold cyan]")
        console.print("  [1] Export hasil ke JSON")
        console.print("  [2] Export hasil ke CSV")
        console.print("  [3] Export hasil ke HTML")
        console.print("  [4] Scan ulang dengan target lain")
        console.print("  [0] Kembali ke Main Menu")

        action = Prompt.ask("Pilih aksi", choices=["1", "2", "3", "4", "0"], default="0")

        if action == "1":
            saved_path = export_findings(data_to_export, fmt="json", prefix=module_prefix)
            last_message = f"[bold green]✔ Berhasil disimpan ke:[/bold green] {saved_path}"
        elif action == "2":
            saved_path = export_findings(data_to_export, fmt="csv", prefix=module_prefix)
            last_message = f"[bold green]✔ Berhasil disimpan ke:[/bold green] {saved_path}"
        elif action == "3":
            saved_path = export_findings(data_to_export, fmt="html", prefix=module_prefix)
            last_message = f"[bold green]✔ Berhasil disimpan ke:[/bold green] {saved_path}"
        elif action == "4":
            clear_screen()
            return "again"
        elif action == "0":
            clear_screen()
            return "menu"


def handle_username_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 1: Username & Social Footprint[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan username target (atau ketik [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        only_found = Confirm.ask("Tampilkan hanya akun yang ditemukan (FOUND)?", default=True)

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Melacak username '{target}'...[/bold green]"):
            findings = asyncio.run(scan_username(target))

        display_data = (
            [item for item in findings if item.status == FindingStatus.FOUND]
            if only_found
            else findings
        )
        title = (
            f"Hasil OSINT Username: {target} [dim](FOUND saja)[/dim]"
            if only_found
            else f"Hasil OSINT Username: {target}"
        )

        next_step = post_scan_actions(
            display_data,
            module_prefix=f"username_{target}",
            table_title=title,
            export_findings_list=findings,
        )
        if next_step == "menu":
            return


def handle_domain_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 2: Domain Recon[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan target domain (contoh: example.com, [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Memetakan infrastruktur '{target}'...[/bold green]"):
            findings = asyncio.run(scan_domain(target))

        next_step = post_scan_actions(
            findings,
            module_prefix=f"domain_{target}",
            table_title=f"Hasil Recon Domain: {target}",
        )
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

        next_step = post_scan_actions(
            findings,
            module_prefix=f"email_{target}",
            table_title=f"Hasil Intelijen Email: {target}",
        )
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

        cleaned_path = target.strip('"').strip("'")
        safe_prefix = Path(cleaned_path).stem or "file"

        next_step = post_scan_actions(
            findings,
            module_prefix=f"file_{safe_prefix}",
            table_title=f"Hasil Forensik File: {cleaned_path}",
        )
        if next_step == "menu":
            return

def handle_phone_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 5: Phone Number Scan[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan nomor telepon atau path file .txt (contoh: 081234567890, +6281234567890, sample_phones.txt; [bold]0[/bold] batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        if target.lower().endswith(".txt") or Path(target.strip('"').strip("'")).is_file():
            with console.status(f"[bold green]Memproses daftar nomor dari '{target}'...[/bold green]"):
                findings = asyncio.run(scan_phone_file(target))
        else:
            with console.status(f"[bold green]Menganalisis nomor telepon '{target}'...[/bold green]"):
                findings = asyncio.run(scan_phone_number(target))

        next_step = post_scan_actions(
            findings,
            module_prefix=f"phone_{target}",
            table_title=f"Hasil Analisis Nomor Telepon: {target}",
        )
        if next_step == "menu":
            return
        
def handle_ip_menu() -> None:
    while True:
        show_banner()
        console.print("[bold yellow]▶ Modul 6: IP Scan[/bold yellow]\n")
        target = Prompt.ask(
            "Masukkan alamat IPv4 atau IPv6 (contoh: 8.8.8.8, [bold]0[/bold] untuk batal)"
        ).strip()

        if target == "0" or not target:
            clear_screen()
            return

        check_ports = Confirm.ask("Pindai port umum secara asinkron?", default=True)
        clear_screen()
        console.print(Panel.fit(BANNER, border_style="green"))
        with console.status(f"[bold green]Memindai alamat IP '{target}'...[/bold green]"):
            findings = asyncio.run(scan_ip_address(target, check_ports=check_ports))

        next_step = post_scan_actions(
            findings,
            module_prefix=f"ip_{target}",
            table_title=f"Hasil Scan IP: {target}",
        )
        if next_step == "menu":
            return

def main_menu() -> None:
    while True:
        show_banner()
        console.print("[bold white]Pilih Modul Investigasi:[/bold white]")
        console.print("  [1] Username & Social Footprint")
        console.print("  [2] Domain Recon")
        console.print("  [3] Email & Breach Intelligence")
        console.print("  [4] Metadata & File Forensics")
        console.print("  [5] Phone Number Scan")
        console.print("  [6] IP Scan")
        console.print("  [0] Keluar")

        choice = Prompt.ask("\nMasukkan pilihan", choices=["1", "2", "3", "4", "5", "6", "0"], default="1")

        if choice == "1":
            handle_username_menu()
        elif choice == "2":
            handle_domain_menu()
        elif choice == "3":
            handle_email_menu()
        elif choice == "4":
            handle_file_menu()
        elif choice == "5":
            handle_phone_menu()
        elif choice == "6":
            handle_ip_menu()
        elif choice == "0":
            clear_screen()
            console.print("[bold green]Terima kasih telah menggunakan LacakKali. Sampai jumpa![/bold green]")
            sys.exit(0)


if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        clear_screen()
        console.print("\n[yellow]Program dihentikan oleh pengguna.[/yellow]")
        sys.exit(0)