import os
import platform
import subprocess
import csv
from datetime import datetime, timezone
from scapy.all import sniff, rdpcap, IP, TCP, UDP, Raw

# ---------------- Packet Parsing ----------------
def parse_packet(pkt):
    ts = datetime.now(timezone.utc).isoformat()
    src = dst = protocol = src_port = dst_port = "N/A"
    length = len(pkt) if hasattr(pkt, '__len__') else "N/A"
    summary = pkt.summary() if hasattr(pkt, "summary") else str(pkt)

    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst
    if pkt.haslayer(TCP):
        protocol = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    if len(summary) > 200:
        summary = summary[:197] + "..."

    return [ts, src, dst, protocol, src_port, dst_port, length, summary]

def write_packet_log_row(row, filename):
    header_needed = not os.path.exists(filename)
    with open(filename, "a", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        if header_needed:
            writer.writerow(["timestamp_utc", "src", "dst", "protocol", "src_port", "dst_port", "len", "summary"])
        writer.writerow(row)

# ---------------- Filtering ----------------
def packet_matches_filter(pkt, filter_choice):
    if filter_choice == "all":
        return True
    if filter_choice == "tcp":
        return pkt.haslayer(TCP)
    if filter_choice == "http":
        if pkt.haslayer(TCP):
            src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
            return src_port in (80, 443) or dst_port in (80, 443)
        return False
    return True

# ---------------- PCAP Parsing ----------------
def parse_pcap_file(pcap_path, filter_choice="all", limit=500):
    try:
        packets = rdpcap(pcap_path)
    except FileNotFoundError:
        print("PCAP file not found:", pcap_path)
        return
    except Exception as e:
        print("Error reading pcap:", e)
        return

    log_filename = f"pcap_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    print(f"Parsing {len(packets)} packets (filter={filter_choice}, showing up to {limit})...")
    count = 0
    for pkt in packets:
        if not packet_matches_filter(pkt, filter_choice):
            continue
        if count >= limit:
            break
        row = parse_packet(pkt)
        write_packet_log_row(row, log_filename)
        count += 1
    print("PCAP parsing complete. Packet summaries written to", log_filename)

# ---------------- Live Capture ----------------
def live_sniff(interface=None, count=100, timeout=None, filter_choice="all"):
    log_filename = f"live_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    print(f"Starting live capture (iface={interface}, count={count}, timeout={timeout}, filter={filter_choice})")
    try:
        packets = sniff(iface=interface, count=count, timeout=timeout)
    except PermissionError:
        print("Permission error: run as root/Administrator to capture packets.")
        return
    except Exception as e:
        print("Error starting sniff:", e)
        return

    count = 0
    for pkt in packets:
        if not packet_matches_filter(pkt, filter_choice):
            continue
        row = parse_packet(pkt)
        write_packet_log_row(row, log_filename)
        count += 1
    print(f"Live capture parsing complete ({count} packets written). See {log_filename}")

# ---------------- Nmap Integration ----------------
def run_nmap_scan(target, options="-sV"):
    log_filename = f"nmap_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    nmap_path = r"C:\Program Files (x86)\Nmap\nmap.exe"  # ← Update this if needed
    cmd = [nmap_path] + options.split() + [target]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        with open(log_filename, "w", encoding="utf-8") as f:
            f.write(result.stdout)
        print(f"Nmap scan complete. Results saved to {log_filename}")
    except Exception as e:
        print("Error running Nmap:", e)

# ---------------- Main Menu ----------------
def main():
    print("Network Monitor with PCAP Parsing, Live Capture, and Nmap Scanning")
    print("1) Parse packets from a PCAP file")
    print("2) Live packet capture and parse")
    print("3) Run Nmap scan")
    choice = input("Choose option (1/2/3): ").strip()

    if choice in ("1", "2"):
        filter_choice = input("Apply filter (all/tcp/http) [default=all]: ").strip().lower() or "all"
        if choice == "1":
            pcap_path = input("Enter path to pcap file: ").strip()
            parse_pcap_file(pcap_path, filter_choice)
        else:
            iface = input("Enter interface (blank=default): ").strip() or None
            count = input("Number of packets (default 100): ").strip()
            timeout = input("Timeout in seconds (optional): ").strip()
            try: count = int(count) if count else 100
            except: count = 100
            try: timeout = int(timeout) if timeout else None
            except: timeout = None
            live_sniff(interface=iface, count=count, timeout=timeout, filter_choice=filter_choice)
    elif choice == "3":
        target = input("Enter target IP or domain: ").strip()
        options = input("Enter Nmap options (default: -sV): ").strip() or "-sV"
        run_nmap_scan(target, options)
    else:
        print("Invalid option.")

if __name__ == "__main__":
    main()
