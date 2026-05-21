import sys
import time
from utils.helpers import clear_screen, print_banner, print_menu, console, print_status
from core.arp_monitor import ARPMonitor
from core.route_analyzer import RouteAnalyzer
from core.report_gen import ReportGenerator

def main():
    while True:
        clear_screen()
        print_banner()
        print_menu()
        
        try:
            choice = input("net-analyzer> ").strip()
            
            if choice == '1':
                clear_screen()
                print_banner()
                console.print("[bold cyan]--- ARP MITM Monitor ---[/bold cyan]")
                print_status("This module continuously monitors the local network for Man-in-the-Middle (MITM) attacks.", "INFO")
                print_status("It works by checking if multiple MAC addresses are claiming the same IP (especially your router's IP).", "INFO")
                print("")
                monitor = ARPMonitor()
                monitor.start_monitoring()
                
                input("\nPress Enter to return to the main menu...")
                
            elif choice == '2':
                clear_screen()
                print_banner()
                console.print("[bold cyan]--- Traceroute Integrity Analysis ---[/bold cyan]")
                print_status("Analyzing network path for suspicious delays or unusual routing deviations.", "INFO")
                print("")
                analyzer = RouteAnalyzer()
                analyzer.run_traceroute()
                
                input("\nPress Enter to return to the main menu...")
                
            elif choice == '3':
                clear_screen()
                print_banner()
                console.print("[bold cyan]--- Full Network Health Report ---[/bold cyan]")
                print("")
                report_gen = ReportGenerator()
                report_gen.generate_report()
                
                input("\nPress Enter to return to the main menu...")
                
            elif choice == '99':
                print_status("Exiting Network Integrity Analyzer. Stay safe!", "SAFE")
                sys.exit(0)
            else:
                print_status("Invalid option. Please try again.", "WARNING")
                time.sleep(1.5)
                
        except KeyboardInterrupt:
            print("\n")
            print_status("Exiting Network Integrity Analyzer. Stay safe!", "SAFE")
            sys.exit(0)
        except Exception as e:
            print_status(f"An unexpected error occurred: {e}", "ALERT")
            input("\nPress Enter to return to the main menu...")

if __name__ == "__main__":
    main()
