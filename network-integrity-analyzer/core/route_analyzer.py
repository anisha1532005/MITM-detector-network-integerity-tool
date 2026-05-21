import subprocess
import platform
import re
from utils.helpers import print_status, console
from db.database import log_event, get_route_baseline, update_route_baseline

class RouteAnalyzer:
    def __init__(self, target_host="8.8.8.8"):
        self.target_host = target_host
        self.is_windows = platform.system() == "Windows"
        self.baseline = get_route_baseline(self.target_host)

    def run_traceroute(self):
        """Runs the system traceroute command and parses the output."""
        print_status(f"Starting Traceroute Analysis to {self.target_host}...", "INFO")
        
        if not self.baseline:
            print_status(f"No baseline found for {self.target_host}. Building new route baseline...", "WARNING")
        
        command = ["tracert", "-d", "-h", "15", self.target_host] if self.is_windows else ["traceroute", "-n", "-m", "15", self.target_host]
        
        try:
            # We use Popen so we can read line by line in real-time
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            
            hop_pattern_win = re.compile(r"^\s*(\d+)\s+(<1 ms|\d+ ms|\*)\s+(<1 ms|\d+ ms|\*)\s+(<1 ms|\d+ ms|\*)\s+([0-9\.\*a-zA-Z\-]+)")
            
            print("")
            console.print("[bold cyan]HOP\tTIME 1\tTIME 2\tTIME 3\tIP ADDRESS[/bold cyan]")
            console.print("-" * 60)

            for line in process.stdout:
                line = line.strip()
                if not line:
                    continue

                if self.is_windows:
                    match = hop_pattern_win.search(line)
                    if match:
                        hop_num_str, t1, t2, t3, ip = match.groups()
                        hop_num = int(hop_num_str)
                        
                        # Basic Anomaly Detection on latency
                        is_slow = False
                        for t in [t1, t2, t3]:
                            if 'ms' in t:
                                val = int(t.replace(' ms', '').replace('<1', '0'))
                                if val > 150: # Threshold for 'suspicious delay'
                                    is_slow = True
                        
                        # Sudden Hop Deviation Logic
                        route_deviation = False
                        if self.baseline and hop_num in self.baseline:
                            expected_ip = self.baseline[hop_num]
                            if expected_ip != ip and ip != '*' and expected_ip != '*':
                                route_deviation = True
                                
                        # Update baseline if none exists
                        if not self.baseline and ip != '*':
                            update_route_baseline(self.target_host, hop_num, ip)

                        if route_deviation:
                            console.print(f"[bold red]{hop_num}\t{t1}\t{t2}\t{t3}\t{ip}  <-- SUDDEN ROUTE DEVIATION (Expected: {self.baseline[hop_num]})[/bold red]")
                            log_event("Traceroute", "ALERT", f"Sudden hop deviation at hop {hop_num}. Expected {self.baseline[hop_num]}, got {ip}")
                        elif is_slow:
                            console.print(f"[bold yellow]{hop_num}\t{t1}\t{t2}\t{t3}\t{ip}  <-- HIGH LATENCY DETECTED[/bold yellow]")
                            log_event("Traceroute", "WARNING", f"High latency detected at hop {hop_num} ({ip}) towards {self.target_host}")
                        elif ip == '*':
                            console.print(f"[dim]{hop_num}\t{t1}\t{t2}\t{t3}\t{ip}  <-- TIMEOUT / FILTERED[/dim]")
                        else:
                            console.print(f"[green]{hop_num}\t{t1}\t{t2}\t{t3}\t{ip}[/green]")
                else:
                    # Linux parsing logic would go here, keeping it simple for now as Windows is priority
                    console.print(line)

            process.wait()
            print_status("Traceroute analysis complete.", "SAFE")
            if not self.baseline:
                print_status(f"Baseline for {self.target_host} successfully saved to database.", "SAFE")
            log_event("Traceroute", "SAFE", f"Completed traceroute analysis to {self.target_host}")

        except Exception as e:
            print_status(f"Error running traceroute: {e}", "ALERT")
            log_event("Traceroute", "ALERT", f"Error running traceroute: {e}")
