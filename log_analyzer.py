import re
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from fake_log_creator import generate_mock_logs
# ==========================================
# 2. PARSE LOGS USING REGEX & PANDAS
# ==========================================
def analyze_logs(filename="server_access.log"):
    # Unified regex matching: IP, Timestamp, Method, Path, Status Code, Response Size
    log_regex = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) - - \[(?P<timestamp>.*?)\] "(?P<method>\w+) (?P<path>.*?) HTTP\/1\.[01]" (?P<status>\d{3}) (?P<size>\d+)'
    
    # Attack identification regex
    sqli_regex = r"(\bOR\b|=|\bUNION\b|--|')" 
    xss_regex = r"(<script>|%3Cscript%3E|alert)"

    parsed_data = []

    print(f"[*] Getting logs from '{filename}' to analyze...")
    with open(filename, "r") as f:
        for line in f:
            match = re.match(log_regex, line)
            if match:
                data = match.groupdict()
                
                # Tag security threats based on pattern match
                if re.search(sqli_regex, data['path'], re.IGNORECASE):
                    data['security_tag'] = 'SQL Injection Attempt'
                elif re.search(xss_regex, data['path'], re.IGNORECASE):
                    data['security_tag'] = 'Cross-Site Scripting (XSS)'
                else:
                    data['security_tag'] = 'Normal Traffic'
                    
                parsed_data = parsed_data + [data]

    # Convert list of dicts to Pandas DataFrame
    df = pd.DataFrame(parsed_data)
    df['status'] = df['status'].astype(int)
    df['size'] = df['size'].astype(int)
    
    return df
generate_mock_logs()


# ==========================================
# 3. RUN INTERACTIVE ANALYSIS
# ==========================================
if __name__ == "__main__":
    log_file = "security_access.log"
    
    # 1. Execute Pipeline
    generate_mock_logs(log_file, num_lines=250)
    df = analyze_logs(log_file)
    
    # 2. Generate Security Metrics
    print("\n=== SYSTEM METRICS & SECURITY INSIGHTS ===")
    
    print("\n[+] Total Requests by Security Tag:")
    print(df['security_tag'].value_counts())
    
    print("\n[+] Suspicious IPs Detected:")
    suspicious_df = df[df['security_tag'] != 'Normal Traffic']
    print(suspicious_df.groupby(['ip', 'security_tag']).size().reset_index(name='attack_count'))
    
    print("\n[+] Most Visited URL Paths (Top 5):")
    print(df['path'].value_counts().head(5))
    
    # Save parsed data to CSV for portfolio showcase
    df.to_csv("parsed_security_logs.csv", index=False)
    print("\n[+] Structured analytics saved cleanly to 'parsed_security_logs.csv'")
    