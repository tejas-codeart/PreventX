import tkinter as tk
from tkinter import messagebox
from detector import Detector

class PreventXGUI:
    def __init__(self):
        self.detector = Detector()

        self.window = tk.Tk()
        self.window.title("PreventX - WiFi Attack Defense System")
        self.window.geometry("450x300")

        label = tk.Label(self.window, text="PreventX Security Dashboard", font=("Arial", 16))
        label.pack(pady=10)

        start_btn = tk.Button(self.window, text="Start Monitoring", font=("Arial", 14), command=self.start_detection)
        start_btn.pack(pady=10)

        stop_btn = tk.Button(self.window, text="Stop", font=("Arial", 14), command=self.stop_detection)
        stop_btn.pack(pady=10)

        self.window.mainloop()

    def start_detection(self):
        messagebox.showinfo("PreventX", "Monitoring started.")
        self.detector.start()

    def stop_detection(self):
        messagebox.showinfo("PreventX", "Stopping monitoring...")
        quit()
