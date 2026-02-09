import customtkinter as ctk
import threading
from scanner_core import PortScanner
from tkinter import messagebox
import tkinter as tk

# Set theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class ScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Pro TCP Port Scanner")
        self.geometry("800x600")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self.scanner = PortScanner()
        self.is_scanning = False

        self._init_ui()

    def _init_ui(self):
        # --- Header ---
        self.header_frame = ctk.CTkFrame(self)
        self.header_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        self.title_label = ctk.CTkLabel(
            self.header_frame, 
            text="TCP Port Scanner", 
            font=("Roboto", 24, "bold")
        )
        self.title_label.pack(pady=10)

        # --- Controls ---
        self.controls_frame = ctk.CTkFrame(self)
        self.controls_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        
        # Target Input
        self.target_label = ctk.CTkLabel(self.controls_frame, text="Target IP/Host:")
        self.target_label.grid(row=0, column=0, padx=10, pady=10)
        
        self.target_entry = ctk.CTkEntry(self.controls_frame, placeholder_text="127.0.0.1", width=200)
        self.target_entry.grid(row=0, column=1, padx=10, pady=10)

        # Port Range
        self.ports_label = ctk.CTkLabel(self.controls_frame, text="Port Range:")
        self.ports_label.grid(row=0, column=2, padx=10, pady=10)
        
        self.start_port = ctk.CTkEntry(self.controls_frame, placeholder_text="1", width=60)
        self.start_port.insert(0, "1")
        self.start_port.grid(row=0, column=3, padx=5, pady=10)
        
        self.dash_label = ctk.CTkLabel(self.controls_frame, text="-")
        self.dash_label.grid(row=0, column=4, padx=2, pady=10)
        
        self.end_port = ctk.CTkEntry(self.controls_frame, placeholder_text="1024", width=60)
        self.end_port.insert(0, "1000")
        self.end_port.grid(row=0, column=5, padx=5, pady=10)

        # Buttons
        self.scan_btn = ctk.CTkButton(
            self.controls_frame, 
            text="Start Scan", 
            command=self.start_scan_thread,
            fg_color="#2CC985", 
            hover_color="#229966"
        )
        self.scan_btn.grid(row=0, column=6, padx=20, pady=10)

        self.stop_btn = ctk.CTkButton(
            self.controls_frame, 
            text="Stop", 
            command=self.stop_scan,
            fg_color="#D63D3D", 
            hover_color="#AA3333",
            state="disabled"
        )
        self.stop_btn.grid(row=0, column=7, padx=10, pady=10)

        # --- Progress ---
        self.progress_bar = ctk.CTkProgressBar(self)
        self.progress_bar.grid(row=3, column=0, padx=20, pady=10, sticky="ew")
        self.progress_bar.set(0)

        # --- Results Area ---
        self.results_frame = ctk.CTkScrollableFrame(self, label_text="Scan Results")
        self.results_frame.grid(row=2, column=0, padx=20, pady=10, sticky="nsew")
        
        # Headers for results
        header_font = ("Roboto", 12, "bold")
        ctk.CTkLabel(self.results_frame, text="Port", font=header_font, width=80).grid(row=0, column=0, padx=5, pady=5)
        ctk.CTkLabel(self.results_frame, text="Status", font=header_font, width=80).grid(row=0, column=1, padx=5, pady=5)
        ctk.CTkLabel(self.results_frame, text="Service", font=header_font, width=150).grid(row=0, column=2, padx=5, pady=5)
        ctk.CTkLabel(self.results_frame, text="Banner", font=header_font, width=300, anchor="w").grid(row=0, column=3, padx=5, pady=5)
        
        self.result_row_idx = 1

        # --- Status Bar ---
        self.status_label = ctk.CTkLabel(self, text="Ready", anchor="w")
        self.status_label.grid(row=4, column=0, padx=20, pady=5, sticky="ew")

    def start_scan_thread(self):
        target = self.target_entry.get()
        if not target:
            messagebox.showerror("Error", "Please enter a target IP or hostname.")
            return

        try:
            start = int(self.start_port.get())
            end = int(self.end_port.get())
        except ValueError:
            messagebox.showerror("Error", "Ports must be integers.")
            return

        if start > end:
            messagebox.showerror("Error", "Start port must be less than end port.")
            return

        # Clear previous results
        for widget in self.results_frame.winfo_children():
            # Keep headers (row 0)
            if hasattr(widget, "grid_info"):
                info = widget.grid_info()
                if int(info["row"]) > 0:
                    widget.destroy()
        
        self.result_row_idx = 1
        self.progress_bar.set(0)
        self.is_scanning = True
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_label.configure(text=f"Scanning {target} ({start}-{end})...")

        # Start scanning in a separate thread
        thread = threading.Thread(target=self.run_scan, args=(target, start, end))
        thread.start()

    def run_scan(self, target, start, end):
        self.scanner.scan_range(
            target, 
            start, 
            end, 
            update_callback=self.update_ui_callback
        )
        
        self.after(0, self.finish_scan)

    def update_ui_callback(self, progress, result):
        # This is called from a background thread, so use 'after' to update GUI safely
        self.after(0, lambda: self._update_progress(progress))
        if result:
            self.after(0, lambda: self._add_result(result))

    def _update_progress(self, progress):
        if progress is not None:
            self.progress_bar.set(progress)

    def _add_result(self, result):
        if "error" in result:
            messagebox.showerror("Scan Error", result["error"])
            return

        # Port
        ctk.CTkLabel(self.results_frame, text=str(result['port'])).grid(row=self.result_row_idx, column=0, padx=5, pady=2)
        # Status
        status_lbl = ctk.CTkLabel(self.results_frame, text=result['status'], text_color="#2CC985")
        status_lbl.grid(row=self.result_row_idx, column=1, padx=5, pady=2)
        # Service
        ctk.CTkLabel(self.results_frame, text=result['service']).grid(row=self.result_row_idx, column=2, padx=5, pady=2)
        # Banner
        banner_text = result['banner'] if len(result['banner']) < 40 else result['banner'][:37] + "..."
        ctk.CTkLabel(self.results_frame, text=banner_text, anchor="w").grid(row=self.result_row_idx, column=3, padx=5, pady=2, sticky="w")

        self.result_row_idx += 1

    def stop_scan(self):
        self.scanner.stop_scan()
        self.status_label.configure(text="Stopping...")

    def finish_scan(self):
        self.is_scanning = False
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.progress_bar.set(1.0)
        self.status_label.configure(text="Scan Finished.")

if __name__ == "__main__":
    app = ScannerApp()
    app.mainloop()
