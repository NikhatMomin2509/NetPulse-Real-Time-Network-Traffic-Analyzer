import tkinter as tk
from tkinter import filedialog
import threading
import sniffer
import analyzer
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


class NetworkAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Packet Analyzer")
        self.root.geometry("900x500")
        self.root.resizable(False, False)

        self.stats = analyzer.PacketStats()
        self.sniffing = False

        # Main Frame
        main_frame = tk.Frame(self.root, padx=20, pady=20)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Left Frame
        left_frame = tk.Frame(main_frame)
        left_frame.pack(side=tk.LEFT, fill=tk.Y)

        # Right Frame (Chart)
        self.right_frame = tk.Frame(main_frame)
        self.right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        # Title
        tk.Label(left_frame, text="Real-Time Packet Statistics",
                 font=("Helvetica", 14, "bold")).pack(pady=10)

        # Labels
        self.total_label = tk.Label(left_frame, text="Total Packets: 0")
        self.total_label.pack(anchor="w")

        self.http_label = tk.Label(left_frame, text="HTTP: 0")
        self.http_label.pack(anchor="w")

        self.https_label = tk.Label(left_frame, text="HTTPS: 0")
        self.https_label.pack(anchor="w")

        self.dns_label = tk.Label(left_frame, text="DNS: 0")
        self.dns_label.pack(anchor="w")

        self.smtp_label = tk.Label(left_frame, text="SMTP: 0")
        self.smtp_label.pack(anchor="w")

        self.other_label = tk.Label(left_frame, text="OTHER: 0")
        self.other_label.pack(anchor="w")

        # Buttons
        tk.Button(left_frame, text="Start Capture", bg="green", fg="white",
                  command=self.start_capture).pack(pady=10)

        tk.Button(left_frame, text="Stop Capture", bg="red", fg="white",
                  command=self.stop_capture).pack(pady=5)

        tk.Button(left_frame, text="Import PCAP", bg="#2196F3", fg="white",
                  command=self.import_pcap).pack(pady=10)

        # Chart
        self.fig, self.ax = plt.subplots(figsize=(4, 4))
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.right_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        self.update_ui()
        self.update_chart()

    # -------------------------------
    # Capture
    # -------------------------------
    def start_capture(self):
        if not self.sniffing:
            self.sniffing = True
            thread = threading.Thread(target=sniffer.start_sniffing, args=(self.stats,))
            thread.daemon = True
            thread.start()

    def stop_capture(self):
        self.sniffing = False
        sniffer.stop_sniffing()

    # -------------------------------
    # PCAP IMPORT
    # -------------------------------
    def import_pcap(self):
        file_path = filedialog.askopenfilename(
            filetypes=[("PCAP Files", "*.pcap")]
        )

        if file_path:
            self.stats.reset()
            analyzer.analyze_pcap(file_path, self.stats)

    # -------------------------------
    # UI UPDATE
    # -------------------------------
    def update_ui(self):
        stats = self.stats.get_stats()

        self.total_label.config(text=f"Total Packets: {stats['total']}")
        self.http_label.config(text=f"HTTP: {stats['HTTP']}")
        self.https_label.config(text=f"HTTPS: {stats['HTTPS']}")
        self.dns_label.config(text=f"DNS: {stats['DNS']}")
        self.smtp_label.config(text=f"SMTP: {stats['SMTP']}")
        self.other_label.config(text=f"OTHER: {stats['OTHER']}")

        self.root.after(1000, self.update_ui)

    # -------------------------------
    # CHART UPDATE
    # -------------------------------
    def update_chart(self):
        stats = self.stats.get_stats()

        labels = []
        sizes = []

        for key, value in stats.items():
            if key != "total" and value > 0:
                labels.append(key)
                sizes.append(value)

        self.ax.clear()

        if sizes:
            self.ax.pie(sizes, labels=labels, autopct="%1.1f%%")
        else:
            self.ax.text(0.5, 0.5, "No Data", ha='center')

        self.canvas.draw()

        self.root.after(2500, self.update_chart)