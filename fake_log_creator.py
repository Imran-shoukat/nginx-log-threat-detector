import re
import random
from datetime import datetime, timedelta

# ==========================================
# 1. GENERATE MOCK LOG DATA (Built-in)
# ==========================================
def generate_mock_logs(filename="server_access.log", num_lines=200):
    ips = ["192.168.1.50", "10.0.0.12", "172.16.254.1", "45.33.22.11", "185.220.101.5"]
    methods = ["GET", "POST", "PUT", "DELETE"]
    paths = ["/index.html", "/login.php", "/api/v1/users", "/dashboard", "/assets/style.css"]
    status_codes = [200, 201, 302, 404, 500]
    
    # Malicious injection payloads for our simulator
    sqli_payloads = ["/products?id=1%20OR%201=1", "/search?q=' UNION SELECT NULL--"]
    xss_payloads = ["/comment?text=<script>alert(1)</script>", "/profile?name=%3Cscript%3E"]

    start_time = datetime.now() - timedelta(days=1)

    print(f"[*] Generating {num_lines} realistic log lines inside '{filename}'...")
    with open(filename, "w") as f:
        for i in range(num_lines):
            ip = random.choice(ips)
            method = random.choice(methods)
            status = random.choice(status_codes)
            size = random.randint(200, 5000)
            #fake 30 seconds delay between each logs
            timestamp = (start_time + timedelta(seconds=i * 30)).strftime("%d/%b/%Y:%H:%M:%S +0000")
            
            # Inject suspicious behaviors randomly every 15 lines
            if i % 15 == 0:
                ip = "185.220.101.5"  # Attacker IP
                path = random.choice(sqli_payloads)
                status = 500
            elif i % 22 == 0:
                ip = "45.33.22.11"   # Attacker IP
                path = random.choice(xss_payloads)
                status = 404
            else:
                path = random.choice(paths)

            # Standard Common Log Format (CLF)
            log_line = f'{ip} - - [{timestamp}] "{method} {path} HTTP/1.1" {status} {size}\n'
            f.write(log_line)
    print("[+] Log file generation complete.\n")
