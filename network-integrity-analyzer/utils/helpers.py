import os
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
import platform

console = Console()

def clear_screen():
    """Clears the terminal screen."""
    if platform.system() == "Windows":
        os.system("cls")
    else:
        os.system("clear")

def print_banner():
    """Prints the tool's ASCII banner."""
    banner = """
    _   __     __                       __       ___                __                     
   / | / /__  / /__      ______  _____/ /__    /   |  ____  ____ _/ /_  ______  ___  _____
  /  |/ / _ \/ __/ | /| / / __ \/ ___/ //_/   / /| | / __ \/ __ `/ / / / /_  / / _ \/ ___/
 / /|  /  __/ /_ | |/ |/ / /_/ / /  / ,<     / ___ |/ / / / /_/ / / /_/ / / /_/  __/ /    
/_/ |_/\___/\__/ |__/|__/\____/_/  /_/|_|   /_/  |_/_/ /_/\__,_/_/\__, / /___/\___/_/     
                                                                 /____/                   
    """
    console.print(Panel(Text(banner, style="bold cyan"), title="Network Path Integrity & MITM Detection CLI", expand=False))

def print_menu():
    """Prints the interactive menu."""
    print("")
    console.print("[bold yellow]Select a module to run:[/bold yellow]")
    print("")
    console.print("  [bold green]1)[/bold green] ARP MITM Monitor (Real-time Gateway MAC and ARP monitoring)")
    console.print("  [bold green]2)[/bold green] Traceroute Integrity Analysis (Hop deviation and latency checks)")
    console.print("  [bold green]3)[/bold green] Full Network Health Report (Generate summary report)")
    console.print("  [bold red]99)[/bold red] Exit")
    print("")

def print_status(message, status="INFO"):
    """Prints formatted status messages."""
    if status == "INFO":
        console.print(f"[bold blue][*][/bold blue] {message}")
    elif status == "SAFE":
        console.print(f"[bold green][+][/bold green] {message}")
    elif status == "WARNING":
        console.print(f"[bold yellow][!][/bold yellow] {message}")
    elif status == "ALERT":
        console.print(f"[bold red][!][/bold red] {message}")
    else:
        console.print(message)
