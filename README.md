# Network Packet Analyzer

A basic Python network packet analyzer that captures live network packets and displays useful packet information in the terminal.

This project was built to practice networking, protocols, packet structure, and low-level cybersecurity concepts using Python and Scapy.

## Features

- Captures live network packets
- Displays packet summaries
- Shows source and destination IP addresses
- Supports IPv4 and IPv6 packets
- Identifies TCP, UDP, and ICMP traffic
- Shows source and destination ports
- Displays the packet layer stack
- Supports reading packets from a PCAP file

## Technologies Used

- Python
- Scapy
- Npcap for Windows packet capture

## Project Structure

```text
network-packet-analyzer/
│
├── analyzer.py
├── packet_parser.py
├── protocol_utils.py
├── requirements.txt
├── README.md
├── .gitignore
└── captures/
