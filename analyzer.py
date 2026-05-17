"""
Basic Network Packet Analyzer using Scapy.
"""

import argparse
from scapy.all import sniff, rdpcap
from packet_parser import display_packet


def analyze_pcap(file_path, count=10):
    """Read packets from a PCAP file and display simple packet summaries."""
    # Load packets from the supplied PCAP file path.
    packets = rdpcap(file_path)
    print(f"Loaded {len(packets)} packets from {file_path}")

    # Show only the first `count` packets so output stays manageable.
    for index, packet in enumerate(packets[:count], start=1):
        print(f"\nPacket {index}:")
        display_packet(packet)


def live_capture(interface=None, count=10, timeout=30):
    """Capture live packets from a network interface and show each packet summary."""
    # Start a live capture using Scapy's sniff() helper.
    print(f"Starting live capture on interface={interface} count={count} timeout={timeout}")
    packets = sniff(iface=interface, count=count, timeout=timeout)
    print(f"Captured {len(packets)} packets")

    # Display each captured packet in order.
    for index, packet in enumerate(packets, start=1):
        print(f"\nLive Packet {index}:")
        display_packet(packet)


def main():
    """Parse command line options and choose file or live capture mode."""
    parser = argparse.ArgumentParser(description="Basic Scapy Network Packet Analyzer")
    parser.add_argument("--pcap", "-r", help="Read packets from a PCAP file")
    parser.add_argument("--iface", "-i", help="Capture live packets from this interface")
    parser.add_argument("--count", "-c", type=int, default=10, help="Number of packets to analyze")
    parser.add_argument("--timeout", "-t", type=int, default=30, help="Timeout for live packet capture in seconds")
    args = parser.parse_args()

    if args.pcap:
        analyze_pcap(args.pcap, count=args.count)
    else:
        live_capture(interface=args.iface, count=args.count, timeout=args.timeout)


if __name__ == "__main__":
    main()
