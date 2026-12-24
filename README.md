# Network Packet Analyzer

A basic Python network packet analyzer that captures live network packets and displays useful packet information in the terminal.

This project was built to practice networking, protocols, packet structure, and low-level cybersecurity concepts using Python and Scapy.

## Features

- Captures live network packets and prints them as they arrive
- Reads packets from a saved PCAP file
- Shows source and destination IP addresses (IPv4 and IPv6)
- Identifies TCP, UDP, ICMP, ICMPv6, and ARP traffic
- Shows source and destination ports
- Displays the packet layer stack
- Ends with a packet count for each protocol

## Technologies Used

- Python 3.10+
- Scapy
- Npcap for Windows packet capture

## Setup

```bash
pip install -r requirements.txt
```

On Windows, also install [Npcap](https://npcap.com/) for live capture.

## Usage

Try it on the included sample file, which needs no special permissions:

```bash
python analyzer.py --pcap captures/sample.pcap --count 0
```

Capture live traffic. This needs `sudo` on macOS and Linux, or an administrator terminal on Windows:

```bash
sudo python analyzer.py --count 20 --timeout 60
```

| Option | What it does | Default |
| --- | --- | --- |
| `--pcap`, `-r` | Read packets from a PCAP file | live capture |
| `--iface`, `-i` | Interface to capture from | chosen by Scapy |
| `--count`, `-c` | Number of packets to analyze, 0 for no limit | 10 |
| `--timeout`, `-t` | Seconds before a live capture stops | 30 |

Only capture traffic on networks you own or have permission to monitor.

## Example Output

```text
Packet 5:
Ether / IP / TCP 192.168.1.10:50500 > 203.0.113.80:http S
  Source: 192.168.1.10
  Destination: 203.0.113.80
  Protocol: TCP
  Source port: 50500
  Destination port: 80
  Layer stack: Ether, IP, TCP
```

## Project Structure

```text
network-packet-analyzer/
├── analyzer.py          # command line options and the capture loop
├── packet_parser.py     # pulls fields out of a packet and prints them
├── captures/sample.pcap # made-up traffic for trying the tool
├── requirements.txt
└── README.md
```
