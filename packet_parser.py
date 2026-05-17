"""
Packet parsing helper functions for the network analyzer.
"""

from protocol_utils import extract_ip_info, format_packet_summary, get_protocols


def parse_packet(packet):
    """Extract structured packet information for display."""
    # build packet info
    packet_info = {
        "summary": format_packet_summary(packet),
        "protocols": get_protocols(packet),
    }

    # add ip, port, and protocol info
    packet_info.update(extract_ip_info(packet))

    return packet_info


def display_packet(packet):
    """Print a readable packet summary with IP and transport details."""
    # parse the packet
    parsed = parse_packet(packet)

    # show packet summary
    print(parsed["summary"])

    # show source and destination addresses
    if parsed.get("src") and parsed.get("dst"):
        print(f"  Source: {parsed['src']}")
        print(f"  Destination: {parsed['dst']}")

    # show main protocol
    if parsed.get("protocol"):
        print(f"  Protocol: {parsed['protocol']}")

    # show source and destination ports
    if parsed.get("sport") or parsed.get("dport"):
        print(f"  Source port: {parsed.get('sport', 'N/A')}")
        print(f"  Destination port: {parsed.get('dport', 'N/A')}")

    # show packet layer stack
    if parsed.get("protocols"):
        print(f"  Layer stack: {', '.join(parsed['protocols'])}")