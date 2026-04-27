from scapy.all import sniff, IP
import analyzer

running = True


def process_packet(packet, stats):
    if packet.haslayer(IP):
        try:
            protocol = analyzer.classify_protocol(packet)
            stats.increment(protocol)
        except:
            pass


def start_sniffing(stats):
    global running
    running = True

    sniff(
        prn=lambda packet: process_packet(packet, stats),
        store=False,
        stop_filter=lambda x: not running
    )


def stop_sniffing():
    global running
    running = False