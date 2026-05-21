from utils.helpers import console, print_status
from db.database import get_all_logs
from rich.table import Table

class ReportGenerator:
    def generate_report(self):
        """Reads logs from the DB and prints a beautifully formatted Rich table."""
        print_status("Fetching data for Full Network Health Report...", "INFO")
        
        logs = get_all_logs()
        
        if not logs:
            print_status("No logs found. Run some modules first!", "WARNING")
            return
            
        table = Table(title="Network Health & Threat Log Report")
        table.add_column("ID", style="dim", width=4)
        table.add_column("Timestamp", style="cyan", width=20)
        table.add_column("Module", style="magenta")
        table.add_column("Severity", justify="center")
        table.add_column("Message", style="white")

        alert_count = 0
        warning_count = 0

        for row in logs:
            severity = row['severity']
            
            # Color code based on severity
            if severity == "SAFE":
                sev_str = f"[bold green]{severity}[/bold green]"
            elif severity == "WARNING":
                sev_str = f"[bold yellow]{severity}[/bold yellow]"
                warning_count += 1
            elif severity == "ALERT":
                sev_str = f"[bold red]{severity}[/bold red]"
                alert_count += 1
            else:
                sev_str = severity
                
            table.add_row(
                str(row['id']),
                row['timestamp'],
                row['module'],
                sev_str,
                row['message']
            )

        console.print(table)
        
        # Summary
        print("")
        if alert_count > 0:
            console.print(f"[bold red]NETWORK STATUS: COMPROMISED OR UNSTABLE ({alert_count} Alerts)[/bold red]")
        elif warning_count > 0:
            console.print(f"[bold yellow]NETWORK STATUS: DEGRADED ({warning_count} Warnings)[/bold yellow]")
        else:
            console.print("[bold green]NETWORK STATUS: SECURE & HEALTHY[/bold green]")
