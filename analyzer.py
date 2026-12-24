"""Basic network packet analyzer: reads live traffic or a saved pcap file."""

import argparse
import sys
from collections import Counter

from scapy.all import sniff
from scapy.error import Scapy_Exception

from packet_parser import display_packet, parse_packet


def analyze(pcap=None, interface=None, count=10, timeout=30):
    """Print each packet as it arrives, then a total for each protocol."""
    totals = Counter()

    # sniff() calls this once for every packet
    def handle_packet(packet):
        info = parse_packet(packet)
        totals[info["protocol"]] += 1
        print(f"\nPacket {totals.total()}:")
        display_packet(info)

    # store=False stops scapy keeping every packet in memory after we print it
    if pcap:
        print(f"Reading {pcap}")
        sniff(offline=pcap, count=count, prn=handle_packet, store=False)
    else:
        print(f"Capturing on {interface or 'default interface'} (ctrl+c to stop)")
        sniff(iface=interface, count=count, timeout=timeout, prn=handle_packet, store=False)

    print(f"\nAnalyzed {totals.total()} packets")
    for protocol, total in totals.most_common():
        print(f"  {protocol}: {total}")


def main():
    parser = argparse.ArgumentParser(description="Basic Scapy Network Packet Analyzer")
    parser.add_argument("--pcap", "-r", help="read packets from a pcap file instead of capturing live")
    parser.add_argument("--iface", "-i", help="interface to capture from (default: scapy picks one)")
    parser.add_argument("--count", "-c", type=int, default=10, help="number of packets to analyze, 0 for no limit (default: 10)")
    parser.add_argument("--timeout", "-t", type=int, default=30, help="seconds before a live capture stops (default: 30)")
    args = parser.parse_args()

    if args.count < 0:
        parser.error("--count cannot be negative")

    try:
        analyze(args.pcap, args.iface, args.count, args.timeout)
    except PermissionError as error:
        # reading raw traffic needs admin rights, so this is the most common failure
        sys.exit(f"Error: {error}\nLive capture needs sudo (macOS/Linux) or an administrator terminal (Windows).")
    except (OSError, ValueError, RuntimeError, Scapy_Exception) as error:
        # missing file, not a pcap, unknown interface, or npcap not installed
        sys.exit(f"Error: {error}")


if __name__ == "__main__":
    main()
