"""
Protocol utility helpers used by the packet parser.
"""

import scapy.all as scapy


def get_protocols(packet):
    """Return the names of all protocol layers found in the packet."""
    # get readable layer names
    return [layer.__name__ for layer in packet.layers()]


def extract_ip_info(packet):
    """Extract IP addresses and transport ports from a packet when available."""
    info = {}

    # get ipv4 addresses
    if scapy.IP in packet:
        info["src"] = packet[scapy.IP].src
        info["dst"] = packet[scapy.IP].dst

    # get ipv6 addresses
    elif scapy.IPv6 in packet:
        info["src"] = packet[scapy.IPv6].src
        info["dst"] = packet[scapy.IPv6].dst

    # get tcp info
    if scapy.TCP in packet:
        info["sport"] = packet[scapy.TCP].sport
        info["dport"] = packet[scapy.TCP].dport
        info["protocol"] = "TCP"

    # get udp info
    elif scapy.UDP in packet:
        info["sport"] = packet[scapy.UDP].sport
        info["dport"] = packet[scapy.UDP].dport
        info["protocol"] = "UDP"

    # get icmp info
    elif scapy.ICMP in packet:
        info["protocol"] = "ICMP"

    # get ipv6 icmp info
    elif scapy.ICMPv6EchoRequest in packet or scapy.ICMPv6EchoReply in packet:
        info["protocol"] = "ICMPv6"

    return info


def format_packet_summary(packet):
    """Create a one-line Scapy summary string for the packet."""
    # get basic packet summary
    return packet.summary()