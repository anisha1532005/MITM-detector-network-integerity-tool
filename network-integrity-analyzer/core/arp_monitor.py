import time
import threading
from scapy.all import ARP, sniff, conf, get_if_hwaddr, get_if_addr
from utils.helpers import print_status
import socket
import platform

class ARPMonitor:
    def __init__(self):
        self.gateway_ip = self._get_default_gateway_ip()
        self.gateway_mac = None
        self.is_monitoring = False
        self.known_macs = {} # IP: MAC
        self.interface = conf.iface

    def _get_default_gateway_ip(self):
        """Attempts to find the default gateway IP."""
        try:
            # A simple cross-platform way to get the default gateway IP
            # Connect a dummy socket to a public IP to see which route it takes
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            
            # Now we get the gateway route for this interface using scapy conf
            for route in conf.route.routes:
                if route[2] != '0.0.0.0' and route[3] == conf.iface:
                    return route[2]
            return None
        except Exception as e:
            return None

    def _process_packet(self, packet):
        """Callback function to process sniffed ARP packets."""
        if not self.is_monitoring:
            return

        if packet.haslayer(ARP):
            # Check if it's an ARP reply (op=2) or request (op=1)
            # We are mainly interested in tracking IP to MAC mappings
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc

            # If we don't have the gateway MAC yet, and this packet is from the gateway IP
            if src_ip == self.gateway_ip and self.gateway_mac is None:
                self.gateway_mac = src_mac
                print_status(f"Baseline Gateway MAC set: [bold cyan]{self.gateway_ip}[/bold cyan] -> [bold cyan]{self.gateway_mac}[/bold cyan]", "INFO")
                self.known_macs[src_ip] = src_mac

            # MITM Detection Logic
            if src_ip in self.known_macs:
                if self.known_macs[src_ip] != src_mac:
                    # MAC address changed for a known IP!
                    if src_ip == self.gateway_ip:
                        print_status(f"MITM ALERT: Gateway MAC address changed! Expected: {self.gateway_mac}, Got: {src_mac}", "ALERT")
                    else:
                        print_status(f"ARP Anomaly: IP {src_ip} MAC changed from {self.known_macs[src_ip]} to {src_mac}", "WARNING")
            else:
                # Add new IP:MAC mapping
                self.known_macs[src_ip] = src_mac

    def start_monitoring(self):
        """Starts the ARP sniffing in a background thread."""
        if not self.gateway_ip:
            print_status("Could not determine default gateway IP. Please ensure you are connected to a network.", "ALERT")
            return

        self.is_monitoring = True
        print_status(f"Starting ARP monitor on interface: {self.interface}", "INFO")
        print_status(f"Detected Default Gateway IP: {self.gateway_ip}", "INFO")
        print_status("Listening for ARP anomalies... (Press Ctrl+C to stop)", "SAFE")
        print_status("Waiting to discover initial Gateway MAC address...", "INFO")

        try:
            # Sniff ARP packets indefinitely
            sniff(filter="arp", prn=self._process_packet, store=0)
        except KeyboardInterrupt:
            self.stop_monitoring()
        except Exception as e:
            if "Npcap" in str(e) or "libpcap" in str(e):
                print_status("Packet capture library missing. On Windows, please install Npcap (https://npcap.com/). On Linux, ensure libpcap is installed and run with sudo.", "ALERT")
            else:
                print_status(f"An error occurred during sniffing: {e}", "ALERT")
            self.stop_monitoring()

    def stop_monitoring(self):
        """Stops the ARP sniffing."""
        self.is_monitoring = False
        print_status("Stopped ARP monitoring.", "INFO")
