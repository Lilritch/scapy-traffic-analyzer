#!/usr/bin/env python3
"""
sniffer.py - Network traffic analyzer with filtering and logging
Usage:
    sudo venv/bin/python3 sniffer.py
    sudo venv/bin/python3 sniffer.py --filter "tcp port 80"
    sudo venv/bin/python3 sniffer.py --count 50
    sudo venv/bin/python3 sniffer.py --interface lo0 --filter "tcp port 8080" --payload
"""

import argparse
import logging
import os
import sys
from datetime import datetime
from scapy.all import conf, sniff, IP, TCP, UDP, Raw

# --- Logging setup ---
LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)
log_file = os.path.join(LOG_DIR, f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    handlers=[
        logging.FileHandler(log_file),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


def process_packet(packet, show_payload):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "Other"

        port_info = ""
        if TCP in packet:
            port_info = f":{packet[TCP].sport} -> :{packet[TCP].dport}"
        elif UDP in packet:
            port_info = f":{packet[UDP].sport} -> :{packet[UDP].dport}"

        timestamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}] {src_ip} -> {dst_ip} [{proto}] {port_info}"
        logger.info(line)

        if show_payload and Raw in packet:
            payload = packet[Raw].load
            try:
                decoded = payload.decode(errors="ignore").strip()
                if decoded:
                    logger.info(f"    Payload: {decoded[:100]}")
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser(description="Simple network traffic analyzer")
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface to capture on (e.g. 'lo0' or 'en0'; default: Scapy's default interface)",
    )
    parser.add_argument("--filter", default="ip", help="BPF filter string (e.g. 'tcp port 80')")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    parser.add_argument("--payload", action="store_true", help="Show packet payload data")
    args = parser.parse_args()

    # On macOS, libpcap handles loopback capture more reliably than Scapy's
    # native BPF socket. macOS includes libpcap with tcpdump.
    if sys.platform == "darwin":
        conf.use_pcap = True

    interface = args.interface or "default"
    backend = "libpcap" if conf.use_pcap else "native"
    logger.info(
        f"Starting capture | interface='{interface}' | backend='{backend}' "
        f"| filter='{args.filter}' | logging to {log_file}"
    )
    logger.info("Press Ctrl+C to stop\n")

    sniff(
        iface=args.interface,
        prn=lambda pkt: process_packet(pkt, args.payload),
        filter=args.filter,
        store=0,
        count=args.count if args.count > 0 else 0
    )


if __name__ == "__main__":
    main()
