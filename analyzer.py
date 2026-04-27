import threading
from scapy.all import TCP, UDP, rdpcap


class PacketStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.total_packets = 0
        self.protocol_count = {
            "HTTP": 0,
            "HTTPS": 0,
            "DNS": 0,
            "SMTP": 0,
            "OTHER": 0
        }

    def increment(self, protocol):
        with self.lock:
            self.total_packets += 1
            if protocol in self.protocol_count:
                self.protocol_count[protocol] += 1
            else:
                self.protocol_count["OTHER"] += 1

    def get_stats(self):
        with self.lock:
            return {
                "total": self.total_packets,
                **self.protocol_count
            }

    def reset(self):
        with self.lock:
            self.total_packets = 0
            for key in self.protocol_count:
                self.protocol_count[key] = 0


# -------------------------------
# PROTOCOL CLASSIFICATION
# -------------------------------
def classify_protocol(packet):
    try:
        if packet.haslayer(TCP):
            dport = packet[TCP].dport

            if dport == 80:
                return "HTTP"
            elif dport == 443:
                return "HTTPS"
            elif dport == 25:
                return "SMTP"

        elif packet.haslayer(UDP):
            dport = packet[UDP].dport

            if dport == 53:
                return "DNS"

        return "OTHER"

    except:
        return "OTHER"


# -------------------------------
# PCAP ANALYSIS (Wireshark Integration)
# -------------------------------
def analyze_pcap(file_path, stats):
    packets = rdpcap(file_path)

    for packet in packets:
        try:
            protocol = classify_protocol(packet)
            stats.increment(protocol)
        except:
            continue