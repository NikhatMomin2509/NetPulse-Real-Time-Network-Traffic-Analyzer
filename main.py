import tkinter as tk
from gui import NetworkAnalyzerGUI

if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkAnalyzerGUI(root)
    root.mainloop()