import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

class PortScanner:
    def __init__(self):
        self.stop_event = threading.Event()
        self.results = []
        self.lock = threading.Lock()

    def scan_port(self, target, port, timeout=0.5):
        """
        Scans a single port.
        Returns a dict with port info if open, None otherwise.
        """
        if self.stop_event.is_set():
            return None

        try:
            # Create a socket object
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            
            # Connection attempt
            result = s.connect_ex((target, port))
            
            if result == 0:
                # Port is open, try to grab banner
                # IMPORTANT: Reset socket or create new one for banner grabbing if needed
                # For now, we reuse, but we need to handle the case where connect_ex
                # succeeds but the port isn't truly ready for data
                
                banner = self.grab_banner(s, target, port)
                service = self.identify_service(port, banner)
                
                info = {
                    "port": port,
                    "status": "Open",
                    "service": service,
                    "banner": banner
                }
                s.close()
                return info
            else:
                s.close()
                return None
                
        except Exception as e:
            return None

    def grab_banner(self, sock, target, port):
        """
        Attempts to grab a service banner from an open port.
        """
        try:
            # Known binary protocols - don't wait for text
            if port in [135, 139, 445]:
                return "Windows Service (Binary Protocol)"
            
            # Send a simple query depending on port, or just wait for receive
            # For HTTP, we might want to send GET /
            if port in [80, 8080, 443]:
                sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
            
            # Receive up to 1024 bytes
            sock.settimeout(2.0) # slightly longer for banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            if not banner:
                return "No Banner"
                
            return banner
        except:
            return "No Banner"

    def identify_service(self, port, banner):
        """
        Identifies service based on port and banner content.
        """
        # 1. Check Banner Content first (More accurate)
        banner_lower = banner.lower()
        if "vmware" in banner_lower:
            return "VMware Auth"
        if "ssh" in banner_lower:
            return "SSH"
        if "ftp" in banner_lower:
            return "FTP"
        if "http" in banner_lower or "html" in banner_lower:
            return "HTTP/Web"
        if "mysql" in banner_lower:
            return "MySQL"
            
        # 2. Fallback to Port Mapping
        common_ports = {
            20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
            25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
            135: "MS-RPC", 139: "NetBIOS", 143: "IMAP", 
            443: "HTTPS", 445: "Microsoft-DS (SMB)",
            902: "VMware Server", 912: "VMware Agent",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 
            6379: "Redis", 8080: "HTTP-Proxy"
        }
        if port in common_ports:
            return common_ports[port]
            
        return "Unknown"

    def scan_range(self, target, start_port, end_port, threads=100, update_callback=None):
        """
        Scans a range of ports using a thread pool.
        update_callback: function(current_port, result)
        """
        self.stop_event.clear()
        self.results = []
        
        total_ports = end_port - start_port + 1
        scanned_count = 0

        # Resolve hostname
        try:
            target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            if update_callback:
                update_callback(None, {"error": "Could not resolve hostname"})
            return

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = []
            for port in range(start_port, end_port + 1):
                if self.stop_event.is_set():
                    break
                future = executor.submit(self.scan_port, target_ip, port)
                futures.append((port, future))

            for port, future in futures:
                if self.stop_event.is_set():
                    break
                
                result = future.result()
                scanned_count += 1
                
                if result:
                    with self.lock:
                        self.results.append(result)
                
                if update_callback:
                    # Calculate progress percentage
                    progress = (scanned_count / total_ports)
                    update_callback(progress, result)

    def stop_scan(self):
        """
        Signals the scanner to stop.
        """
        self.stop_event.set()
