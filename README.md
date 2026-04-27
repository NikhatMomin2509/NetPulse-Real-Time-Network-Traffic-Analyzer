# Real-Time Network Packet Analyzer

## Description
A professional desktop application that captures live network traffic passing through your machine and visualizes the protocol distribution in real-time. Designed with multithreading and robust memory management conventions, this tool serves as an excellent lightweight diagnostic application for network administrators and security engineers without the bloat of standard analyzers.

## Features
- **Live Packet Capture:** Securely sniffs packets across active interfaces using `Scapy` without freezing operations.
- **Protocol Classification:** Programmatically inspects transport layers (TCP/UDP) to infer application-level protocols like HTTP, HTTPS, DNS, and SMTP based on Standard IEEE mappings.
- **Asynchronous Graphical Presentation:** Embedded `Tkinter` application that stays buttery smooth even when thousands of packets are parsed a second.
- **Real-time Pie Chart:** Visualizes live data using a dynamically updating `Matplotlib` chart seamlessly integrated into Tkinter frames.
- **Thread-safe Metrics Engine:** Eliminates race conditions with precision mutex locks, ensuring 100% accurate system statistics.

## Tech Stack
- **Language:** Python 3.9+
- **Network Capture Core:** Scapy 
- **System API Mapping:** Npcap (Windows specific requirement)
- **GUI Engine:** Tkinter
- **Visualization Logic:** Matplotlib
- **Concurrency:** Built-in Python Threading module (Thread-Locks and Daemons)

## How to Run

1. **Install OS Network Prerequisites (Windows Only):** 
   Download and install [Npcap](https://npcap.com/) (often installed automatically alongside Wireshark). Make sure "WinPcap API-compatible Mode" is enabled during installation.

2. **Install Python Packages:** 
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Project:**
   ```bash
   python main.py
   ```
   *Note: Because raw sockets are restricted by operating systems, you may need to launch your terminal application as an Administrator to execute raw sniffing operations successfully.*

## Screenshots

*(Insert placeholder image link here)*
![Network Analyzer Preview](https://via.placeholder.com/800x450.png?text=Network+Packet+Analyzer+GUI)
