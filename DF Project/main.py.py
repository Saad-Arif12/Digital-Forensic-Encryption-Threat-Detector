# ... (all the previous imports and classes remain exactly the same until the ForensicTool class)
# I'll only replace the export methods for clarity. 
# But for completeness, here's the full code with fixed exports.

import os
import sys
import math
import hashlib
import zipfile
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext, simpledialog, Menu
from datetime import datetime
import csv
import struct
import re

# Optional PDF export
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

# ------------------------------------------------------------
#   THREAT DETECTION ENGINE (same as before)
# ------------------------------------------------------------
class ThreatDetector:
    SUSPECT_EXTENSIONS = {'.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar', '.dll', '.ocx', '.msi'}
    RANSOM_KEYWORDS = re.compile(r'(ransom|decrypt|recover|crypt|lock|unlock|encrypt|bitlocker|cerber|locky|wannacry|petya|badblock)', re.IGNORECASE)
    hash_blacklist = set()
    
    @classmethod
    def load_blacklist_from_csv(cls, csv_path):
        try:
            with open(csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    sha = row.get('sha256') or row.get('SHA256') or row.get('hash')
                    if sha and len(sha) == 64:
                        cls.hash_blacklist.add(sha.lower())
            return len(cls.hash_blacklist)
        except:
            return 0
    
    @classmethod
    def is_threat(cls, filepath, entropy, encryption_type, sha256_hash):
        reasons = []
        name = os.path.basename(filepath)
        ext = os.path.splitext(filepath)[1].lower()
        size = os.path.getsize(filepath) if os.path.exists(filepath) else 0
        
        if sha256_hash.lower() in cls.hash_blacklist:
            reasons.append("Matches known malware hash")
        if ext in cls.SUSPECT_EXTENSIONS and entropy > 7.0:
            reasons.append(f"Suspicious executable with high entropy ({entropy})")
        if ext in cls.SUSPECT_EXTENSIONS and size < 500*1024 and entropy > 7.5:
            reasons.append("Small executable with very high entropy - possible dropper")
        if cls.RANSOM_KEYWORDS.search(name):
            reasons.append("Filename contains ransomware-related keyword")
        if encryption_type == "Possible Encryption" and ext in cls.SUSPECT_EXTENSIONS:
            reasons.append("Encrypted executable of unknown type")
        if name.lower() in ['readme.txt', 'how_to_decrypt.txt', 'decrypt_instructions.txt', 'ransom_note.txt']:
            reasons.append("Suspicious ransom note filename")
        
        if reasons:
            return True, "; ".join(reasons)
        return False, ""

# ------------------------------------------------------------
#   ENCRYPTION DETECTION ENGINE (same as before)
# ------------------------------------------------------------
class EncryptionDetector:
    @staticmethod
    def sha256(file_path):
        try:
            sha = hashlib.sha256()
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha.update(chunk)
            return sha.hexdigest()
        except:
            return "ERROR"
    
    @staticmethod
    def shannon_entropy(data):
        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = data.count(x) / len(data)
            if p_x > 0:
                entropy -= p_x * math.log2(p_x)
        return round(entropy, 2)
    
    @staticmethod
    def file_entropy(file_path, sample_size=256*1024):
        try:
            with open(file_path, 'rb') as f:
                data = f.read(sample_size)
            return EncryptionDetector.shannon_entropy(data)
        except:
            return 0.0
    
    @staticmethod
    def magic_bytes(file_path):
        try:
            with open(file_path, 'rb') as f:
                head = f.read(512)
            sigs = {
                b'\x25\x50\x44\x46': ('PDF', 0),
                b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1': ('MS Office (97-2003)', 0),
                b'\x50\x4B\x03\x04': ('ZIP / Office 2007+', 0),
                b'\x52\x61\x72\x21': ('RAR', 0),
                b'\x37\x7A\xBC\xAF\x27\x1C': ('7z', 0),
                b'PK\x03\x04': ('ZIP', 0),
                b'\x30\x82': ('PKCS#7 certificate', 0),
                b'-----BEGIN PGP MESSAGE-----': ('PGP', 0),
                b'\x42\x49\x54\x4C\x4F\x43\x4B': ('BitLocker', 3),
                b'\x56\x45\x52\x41\x43\x52\x59\x50\x54': ('VeraCrypt', 0),
                b'\x41\x45\x53\x00\x00\x00': ('AES Crypt v2', 0),
                b'\x41\x45\x53\x20\x56\x31': ('AES Crypt v1', 0),
            }
            for magic, (name, offset) in sigs.items():
                if head[offset:offset+len(magic)] == magic:
                    return name
            return None
        except:
            return None
    
    @staticmethod
    def is_efs_encrypted(file_path):
        if sys.platform != 'win32':
            return False, ""
        try:
            output = os.popen(f'cipher /c "{file_path}"').read()
            if "Encrypted" in output:
                import re
                owner = re.search(r"CN=([^,\n]+)", output)
                owner_str = owner.group(1) if owner else "Unknown"
                return True, owner_str
            return False, ""
        except:
            return False, ""
    
    @staticmethod
    def is_archive_encrypted(file_path, magic_type):
        ext = os.path.splitext(file_path)[1].lower()
        if ext == '.zip':
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    for info in zf.infolist():
                        if info.flag_bits & 0x1:
                            return True, "ZIP encrypted (password protected)"
                return False, "ZIP not encrypted"
            except:
                return False, "ZIP read error"
        elif ext == '.7z':
            return True, "7z may be encrypted (manual check needed)"
        elif ext == '.rar':
            try:
                with open(file_path, 'rb') as f:
                    head = f.read(7)
                    if head.startswith(b'Rar!\x1a\x07\x00') or head.startswith(b'Rar!\x1a\x07\x01'):
                        return True, "RAR archive (may be encrypted)"
            except:
                pass
            return False, "RAR detection incomplete"
        else:
            return False, "Not an archive"
    
    @staticmethod
    def pdf_encryption_info(file_path):
        try:
            with open(file_path, 'rb') as f:
                data = f.read(1024*1024)
                if b'/Encrypt' in data:
                    if b'/AES' in data:
                        return "PDF encrypted (AES-128/256)"
                    elif b'/RC4' in data:
                        return "PDF encrypted (RC4)"
                    else:
                        return "PDF encrypted (unknown method)"
            return "PDF not encrypted"
        except:
            return "PDF read error"
    
    @staticmethod
    def office_encryption_info(file_path):
        ext = os.path.splitext(file_path)[1].lower()
        if ext in ['.docx', '.xlsx', '.pptx']:
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    if 'encryptionInfo.xml' in zf.namelist():
                        return "Office OpenXML encrypted"
                return "Office OpenXML not encrypted"
            except:
                return "OpenXML read error"
        elif ext in ['.doc', '.xls', '.ppt']:
            try:
                with open(file_path, 'rb') as f:
                    f.seek(0x20)
                    flags = struct.unpack('<H', f.read(2))[0]
                    if flags & 0x01:
                        return "MS Office (old) encrypted"
                return "MS Office (old) not encrypted"
            except:
                return "Old Office read error"
        return "Not an Office file"

# ------------------------------------------------------------
#   MAIN FORENSIC TOOL WITH RELIABLE EXPORT
# ------------------------------------------------------------
class ForensicTool:
    def __init__(self, root):
        self.root = root
        self.root.title("Professional Forensic Encryption & Threat Detector")
        self.root.geometry("1350x850")
        self.root.configure(bg="#0A0F1A")
        
        self.scan_thread = None
        self.stop_flag = False
        self.results = []   # list of dicts
        self.current_path = ""
        
        self.setup_menu()
        self.setup_ui()
        
    def setup_menu(self):
        menubar = Menu(self.root)
        self.root.config(menu=menubar)
        
        file_menu = Menu(menubar, tearoff=0)
        menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="Export Results to CSV", command=self.export_csv)
        if REPORTLAB_AVAILABLE:
            file_menu.add_command(label="Export Results to PDF", command=self.export_pdf)
        else:
            file_menu.add_command(label="PDF Export (reportlab missing)", state=tk.DISABLED)
        file_menu.add_separator()
        file_menu.add_command(label="Clear Results", command=self.clear_results)
        file_menu.add_command(label="Exit", command=self.root.quit)
        
        help_menu = Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About", command=self.show_about)
    
    def show_about(self):
        messagebox.showinfo("About", 
            "Forensic Encryption & Threat Detector\nVersion 2.0\n\n"
            "Detects encrypted files and potential threats (malware, ransomware).\n"
            "Red rows indicate suspicious files.\n\n"
            "Export CSV or PDF for reporting.")
    
    def setup_ui(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("Treeview", background="#1E1E2E", foreground="#FFFFFF", fieldbackground="#1E1E2E", rowheight=26)
        style.configure("Treeview.Heading", background="#2D2D3F", foreground="#00FFCC", font=('Segoe UI', 10, 'bold'))
        style.configure("TButton", background="#2D89EF", foreground="white", borderwidth=0, padding=5)
        style.map("TButton", background=[('active', '#1B5FAD')])
        style.configure("TLabel", background="#0A0F1A", foreground="#FFFFFF")
        style.configure("TFrame", background="#0A0F1A")
        style.configure("TLabelframe", background="#0A0F1A", foreground="#FFFFFF")
        style.configure("TLabelframe.Label", background="#0A0F1A", foreground="#FFFFFF")
        
        main = ttk.Frame(self.root, padding="10")
        main.pack(fill=tk.BOTH, expand=True)
        
        # Control panel
        ctrl = ttk.LabelFrame(main, text="Scan Target", padding="10")
        ctrl.pack(fill=tk.X, pady=5)
        
        ttk.Label(ctrl, text="Path:").grid(row=0, column=0, sticky=tk.W, padx=5)
        self.path_var = tk.StringVar()
        ttk.Entry(ctrl, textvariable=self.path_var, width=70).grid(row=0, column=1, padx=5)
        ttk.Button(ctrl, text="Browse Folder", command=self.browse_folder).grid(row=0, column=2, padx=5)
        ttk.Button(ctrl, text="Browse Drive", command=self.browse_drive).grid(row=0, column=3, padx=5)
        
        # Options frame
        opt_frame = ttk.Frame(ctrl)
        opt_frame.grid(row=1, column=0, columnspan=4, sticky=tk.W, pady=10)
        self.deep_scan = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt_frame, text="Deep scan (entropy + archive test)", variable=self.deep_scan).pack(anchor=tk.W, side=tk.LEFT)
        
        ttk.Button(opt_frame, text="Import Malware Hash Blacklist (CSV)", command=self.import_blacklist).pack(side=tk.LEFT, padx=20)
        self.blacklist_status = tk.StringVar(value="No blacklist loaded")
        ttk.Label(opt_frame, textvariable=self.blacklist_status, foreground="#FFAA00").pack(side=tk.LEFT)
        
        # Buttons
        btn_frame = ttk.Frame(ctrl)
        btn_frame.grid(row=2, column=0, columnspan=4, pady=5, sticky=tk.W)
        ttk.Button(btn_frame, text="Start Scan", command=self.start_scan).pack(side=tk.LEFT, padx=5)
        self.stop_btn = ttk.Button(btn_frame, text="Stop", command=self.stop_scan, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=5)
        self.progress = ttk.Progressbar(ctrl, mode='determinate', length=400)
        self.progress.grid(row=3, column=0, columnspan=4, pady=5, sticky=tk.EW)
        self.status_label = ttk.Label(ctrl, text="Ready")
        self.status_label.grid(row=4, column=0, columnspan=4, sticky=tk.W)
        
        # Results tree
        tree_frame = ttk.LabelFrame(main, text="Detected Encrypted / Threat Files", padding="5")
        tree_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        columns = ("Path", "Encryption Type", "Details", "Entropy", "SHA256", "Threat", "Threat Reason")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=20)
        self.tree.heading("Path", text="File Path")
        self.tree.heading("Encryption Type", text="Encryption Type")
        self.tree.heading("Details", text="Details")
        self.tree.heading("Entropy", text="Entropy")
        self.tree.heading("SHA256", text="SHA256 (first 12)")
        self.tree.heading("Threat", text="Threat")
        self.tree.heading("Threat Reason", text="Threat Reason")
        
        self.tree.column("Path", width=400)
        self.tree.column("Encryption Type", width=160)
        self.tree.column("Details", width=200)
        self.tree.column("Entropy", width=70)
        self.tree.column("SHA256", width=120)
        self.tree.column("Threat", width=60)
        self.tree.column("Threat Reason", width=200)
        
        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.tree.tag_configure('threat', foreground='red')
        
        # Right-click context menu
        self.context_menu = tk.Menu(self.root, tearoff=0)
        self.context_menu.add_command(label="Copy Path", command=self.copy_path)
        self.context_menu.add_command(label="Export Selected to CSV", command=self.export_selected)
        self.tree.bind("<Button-3>", self.show_context_menu)
        
        # Export buttons (bottom)
        export_frame = ttk.Frame(main)
        export_frame.pack(fill=tk.X, pady=5)
        ttk.Button(export_frame, text="Export All to CSV", command=self.export_csv).pack(side=tk.LEFT, padx=5)
        if REPORTLAB_AVAILABLE:
            ttk.Button(export_frame, text="Export to PDF Report", command=self.export_pdf).pack(side=tk.LEFT, padx=5)
        else:
            ttk.Label(export_frame, text="PDF export requires reportlab", foreground="#FF8888").pack(side=tk.LEFT, padx=5)
        ttk.Button(export_frame, text="Clear Results", command=self.clear_results).pack(side=tk.RIGHT, padx=5)
        
        # Log
        log_frame = ttk.LabelFrame(main, text="Log", padding="5")
        log_frame.pack(fill=tk.BOTH, expand=True)
        self.log = scrolledtext.ScrolledText(log_frame, height=8, bg="#1E1E2E", fg="#00FFCC", font=("Consolas", 9))
        self.log.pack(fill=tk.BOTH, expand=True)
    
    def browse_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.path_var.set(folder)
    
    def browse_drive(self):
        if sys.platform == 'win32':
            import string
            drives = [d+':\\' for d in string.ascii_uppercase if os.path.exists(d+':\\')]
            if not drives:
                messagebox.showerror("Error", "No drives found")
                return
            d = simpledialog.askstring("Select Drive", f"Available drives:\n{', '.join(drives)}\n\nEnter letter (e.g., C):")
            if d:
                d = d.strip().upper()
                if not d.endswith(':'):
                    d = d + ':'
                if not d.endswith('\\'):
                    d = d + '\\'
                if os.path.exists(d):
                    self.path_var.set(d)
                else:
                    messagebox.showerror("Error", "Drive not accessible")
        else:
            self.browse_folder()
    
    def import_blacklist(self):
        fname = filedialog.askopenfilename(filetypes=[("CSV files", "*.csv")])
        if fname:
            count = ThreatDetector.load_blacklist_from_csv(fname)
            self.blacklist_status.set(f"Loaded {count} malware hashes")
            self.log_msg(f"Imported {count} blacklisted hashes from {fname}")
    
    def log_msg(self, msg):
        self.log.insert(tk.END, f"{datetime.now().strftime('%H:%M:%S')} - {msg}\n")
        self.log.see(tk.END)
        self.root.update_idletasks()
    
    def start_scan(self):
        target = self.path_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showerror("Error", "Select a valid folder or drive")
            return
        
        self.stop_flag = False
        self.results = []
        self.clear_results()
        self.log_msg(f"Starting scan of {target} ...")
        self.status_label.config(text="Counting files...")
        self.progress['value'] = 0
        self.stop_btn.config(state=tk.NORMAL)
        
        self.scan_thread = threading.Thread(target=self.scan_worker, args=(target,), daemon=True)
        self.scan_thread.start()
    
    def stop_scan(self):
        self.stop_flag = True
        self.log_msg("Stopping scan...")
    
    def scan_worker(self, target):
        total_files = 0
        for _, _, files in os.walk(target):
            total_files += len(files)
        scanned = 0
        
        def update_progress():
            if total_files > 0:
                percent = (scanned / total_files) * 100
                self.progress['value'] = percent
                self.status_label.config(text=f"Scanned {scanned}/{total_files} files ({len(self.results)} flagged)")
        
        for root, dirs, files in os.walk(target):
            if self.stop_flag:
                self.log_msg("Scan aborted by user")
                break
            for file in files:
                if self.stop_flag:
                    break
                full = os.path.join(root, file)
                scanned += 1
                update_progress()
                try:
                    result = self.analyze_file(full)
                    if result:
                        self.results.append(result)
                        self.root.after(0, self.add_result, result)
                except Exception as e:
                    self.log_msg(f"Error on {full}: {e}")
        self.root.after(0, self.scan_done)
    
    def analyze_file(self, filepath):
        magic = EncryptionDetector.magic_bytes(filepath)
        ext = os.path.splitext(filepath)[1].lower()
        sha256_full = EncryptionDetector.sha256(filepath)
        sha256_short = sha256_full[:12]
        entropy = EncryptionDetector.file_entropy(filepath)
        
        # EFS
        efs, owner = EncryptionDetector.is_efs_encrypted(filepath)
        if efs:
            enc_type = "EFS (Windows)"
            details = f"Owner: {owner}"
            is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
            return {"path": filepath, "enc_type": enc_type, "details": details,
                    "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                    "threat": is_threat, "threat_reason": threat_reason}
        
        # PDF
        if magic == "PDF":
            info = EncryptionDetector.pdf_encryption_info(filepath)
            if "encrypted" in info.lower():
                enc_type = "PDF"
                details = info
                is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
                return {"path": filepath, "enc_type": enc_type, "details": details,
                        "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                        "threat": is_threat, "threat_reason": threat_reason}
        
        # Office
        if ext in ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx']:
            info = EncryptionDetector.office_encryption_info(filepath)
            if "encrypted" in info.lower():
                enc_type = "MS Office"
                details = info
                is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
                return {"path": filepath, "enc_type": enc_type, "details": details,
                        "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                        "threat": is_threat, "threat_reason": threat_reason}
        
        # Archives
        if ext in ['.zip', '.7z', '.rar']:
            enc, detail = EncryptionDetector.is_archive_encrypted(filepath, magic)
            if enc:
                enc_type = f"{ext.upper()[1:]} Archive"
                details = detail
                is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
                return {"path": filepath, "enc_type": enc_type, "details": details,
                        "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                        "threat": is_threat, "threat_reason": threat_reason}
        
        # Container encryption
        if magic in ["BitLocker", "VeraCrypt", "PGP", "AES Crypt v2", "AES Crypt v1"]:
            enc_type = magic
            details = "Container / Volume encryption"
            is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
            return {"path": filepath, "enc_type": enc_type, "details": details,
                    "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                    "threat": is_threat, "threat_reason": threat_reason}
        
        # Deep scan high entropy
        if self.deep_scan.get() and entropy > 7.0:
            safe_exts = {'.jpg','.jpeg','.png','.gif','.mp4','.avi','.mov','.mp3','.wav','.zip','.rar','.7z'}
            if ext not in safe_exts or (ext in safe_exts and entropy > 7.9):
                enc_type = "Possible Encryption"
                details = f"High entropy ({entropy}) - may be encrypted/compressed"
                is_threat, threat_reason = ThreatDetector.is_threat(filepath, entropy, enc_type, sha256_full)
                return {"path": filepath, "enc_type": enc_type, "details": details,
                        "entropy": entropy, "sha256": sha256_short, "sha256_full": sha256_full,
                        "threat": is_threat, "threat_reason": threat_reason}
        return None
    
    def add_result(self, res):
        threat_str = "Yes" if res['threat'] else "No"
        item_id = self.tree.insert("", tk.END, values=(
            res["path"], res["enc_type"], res["details"], res["entropy"], 
            res["sha256"], threat_str, res["threat_reason"]
        ))
        if res['threat']:
            self.tree.item(item_id, tags=('threat',))
    
    def scan_done(self):
        self.stop_btn.config(state=tk.DISABLED)
        threat_count = sum(1 for r in self.results if r['threat'])
        self.status_label.config(text=f"Scan complete. Found {len(self.results)} encrypted/threat files ({threat_count} flagged as threats).")
        self.log_msg(f"Scan finished. Total flagged: {len(self.results)} (Threats: {threat_count})")
        self.progress['value'] = 100
    
    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results = []
        self.log_msg("Results cleared.")
    
    # ---------------------- FIXED EXPORT METHODS ----------------------
    def export_csv(self):
        """Export all results to CSV with error handling"""
        if not self.results:
            messagebox.showwarning("No Data", "No results to export. Please run a scan first.")
            return
        
        # Ask for file location
        fname = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Save CSV Report"
        )
        if not fname:
            return  # user cancelled
        
        try:
            with open(fname, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = ["path", "enc_type", "details", "entropy", "sha256", "threat", "threat_reason"]
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                for row in self.results:
                    # Ensure each row has all keys (safety)
                    clean_row = {k: row.get(k, "") for k in fieldnames}
                    writer.writerow(clean_row)
            
            self.log_msg(f"Successfully exported {len(self.results)} records to {fname}")
            messagebox.showinfo("Export Successful", f"CSV saved to:\n{fname}")
        except Exception as e:
            error_msg = f"Failed to export CSV: {str(e)}"
            self.log_msg(error_msg)
            messagebox.showerror("Export Error", error_msg)
    
    def export_pdf(self):
        """Export results to PDF with error handling"""
        if not REPORTLAB_AVAILABLE:
            messagebox.showerror("Missing Library", "PDF export requires reportlab.\nInstall with: pip install reportlab")
            return
        
        if not self.results:
            messagebox.showwarning("No Data", "No results to export. Please run a scan first.")
            return
        
        fname = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            title="Save PDF Report"
        )
        if not fname:
            return
        
        try:
            doc = SimpleDocTemplate(fname, pagesize=A4, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
            styles = getSampleStyleSheet()
            elements = []
            
            # Title
            title_style = styles['Title']
            elements.append(Paragraph("Forensic Encryption & Threat Report", title_style))
            elements.append(Spacer(1, 12))
            
            # Metadata
            normal_style = styles['Normal']
            elements.append(Paragraph(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal_style))
            elements.append(Paragraph(f"Target: {self.path_var.get()}", normal_style))
            elements.append(Paragraph(f"Total flagged files: {len(self.results)}", normal_style))
            threat_count = sum(1 for r in self.results if r.get('threat', False))
            elements.append(Paragraph(f"Threats detected: {threat_count}", normal_style))
            elements.append(Spacer(1, 20))
            
            # Table data
            data = [["File Path", "Encryption Type", "Threat", "Threat Reason", "Entropy"]]
            for r in self.results[:500]:  # limit to 500 rows for performance
                data.append([
                    r.get('path', '')[:80],
                    r.get('enc_type', ''),
                    "Yes" if r.get('threat', False) else "No",
                    r.get('threat_reason', '')[:60],
                    str(r.get('entropy', '0.0'))
                ])
            
            table = Table(data, repeatRows=1)
            table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.grey),
                ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('FONTSIZE', (0,0), (-1,0), 10),
                ('BOTTOMPADDING', (0,0), (-1,0), 8),
                ('BACKGROUND', (0,1), (-1,-1), colors.beige),
                ('GRID', (0,0), (-1,-1), 0.5, colors.black),
                ('FONTSIZE', (0,1), (-1,-1), 8),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ]))
            elements.append(table)
            
            doc.build(elements)
            self.log_msg(f"PDF report saved to {fname}")
            messagebox.showinfo("Export Successful", f"PDF saved to:\n{fname}")
        except Exception as e:
            error_msg = f"PDF export failed: {str(e)}"
            self.log_msg(error_msg)
            messagebox.showerror("Export Error", error_msg)
    
    def export_selected(self):
        """Export only the selected row to CSV"""
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Please right-click on a row and select 'Export Selected to CSV'")
            return
        
        item = self.tree.item(sel[0])
        values = item['values']
        # values order: Path, Encryption Type, Details, Entropy, SHA256, Threat, Threat Reason
        if len(values) < 7:
            messagebox.showerror("Error", "Invalid data in selected row")
            return
        
        fname = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not fname:
            return
        
        try:
            with open(fname, 'w', newline='', encoding='utf-8') as csvf:
                writer = csv.writer(csvf)
                writer.writerow(["Path", "Encryption Type", "Details", "Entropy", "SHA256", "Threat", "Threat Reason"])
                writer.writerow(values)
            self.log_msg(f"Exported selected file to {fname}")
            messagebox.showinfo("Export Successful", f"Selected row exported to:\n{fname}")
        except Exception as e:
            self.log_msg(f"Export selected failed: {e}")
            messagebox.showerror("Error", f"Failed to export: {e}")
    
    def copy_path(self):
        sel = self.tree.selection()
        if sel:
            item = self.tree.item(sel[0])
            path = item['values'][0]
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
            self.log_msg(f"Copied path: {path}")
    
    def show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.post(event.x_root, event.y_root)

# ------------------------------------------------------------
#   RUN
# ------------------------------------------------------------
if __name__ == "__main__":
    root = tk.Tk()
    app = ForensicTool(root)
    root.mainloop()