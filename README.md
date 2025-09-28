Network Monitor with Packet Parsing, live capture, and Nmap scan

This Python-based tool allows you to monitor network traffic by parsing packets from PCAP files or capturing live traffic. It supports filtering by protocol and logs detailed packet summaries to timestamped CSV files.

Features

- ✅ Parse packets from `.pcap` or `.pcapng` files
- ✅ Live packet capture using Scapy
- ✅ Filters: `all`, `tcp`, `http` (port 80/443)
- ✅ Logs include timestamp, IPs, protocol, ports, length, and summary
- ✅ Auto-generates timestamped log files for easy tracking
- ✅ Uses Nmap to scan the domain or the network 

Requirements

- Python 3.7+
- Scapy (`pip install scapy`)
- Run as Administrator/root for live sniffing

Usage

- python Network_Monitor.py
- choose the preferred option
- for option 1
	-> Apply filter (all/tcp/http) [default=all]
	->Enter path to pcap file
- for option 2
	-> Apply filter (all/tcp/http) [default=all]
	-> Enter interface (blank=default)
	-> Number of packets (default 100)
	-> Timeout in seconds (optional)
- for option 3
	-> give the domain or IP address
	-> Enter Nmap option (default: -sV)
	-> Saves the data in the same directory 