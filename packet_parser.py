"""Pulls the useful fields out of a scapy packet and prints them."""

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6


def parse_packet(packet):
    """Return the packet's summary, layers, protocol, addresses and ports."""
    # layers run from the outside in, for example Ether, IP, TCP
    layers = [layer.__name__ for layer in packet.layers()]
    info = {"summary": packet.summary(), "layers": layers, "protocol": "Other"}

    # a packet carries ipv4 or ipv6 addresses, never both at this level
    for ip_version in (IP, IPv6):
        if ip_version in packet:
            info["src"] = packet[ip_version].src
            info["dst"] = packet[ip_version].dst
            break

    # only tcp and udp have ports
    for transport in (TCP, UDP):
        if transport in packet:
            info["protocol"] = transport.__name__
            info["sport"] = packet[transport].sport
            info["dport"] = packet[transport].dport
            return info

    if ICMP in packet:
        info["protocol"] = "ICMP"
    # scapy has a separate class for each icmpv6 message type, so match on the name
    elif any(name.startswith("ICMPv6") for name in layers):
        info["protocol"] = "ICMPv6"
    elif ARP in packet:
        info["protocol"] = "ARP"

    return info


def display_packet(info):
    """Print the result of parse_packet, skipping fields the packet does not have."""
    print(info["summary"])

    if "src" in info:
        print(f"  Source: {info['src']}")
        print(f"  Destination: {info['dst']}")

    print(f"  Protocol: {info['protocol']}")

    if "sport" in info:
        print(f"  Source port: {info['sport']}")
        print(f"  Destination port: {info['dport']}")

    print(f"  Layer stack: {', '.join(info['layers'])}")
