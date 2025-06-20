import re
import sys

def analyze_log(log_path):
    suspicious_patterns = [
        r'Failed password.*from (?P<ip>\d+\.\d+\.\d+\.\d+)',  # failed logins
        r'Accepted password.*from (?P<ip>\d+\.\d+\.\d+\.\d+)',  # successful login (track root if needed)
        r'root login.*from (?P<ip>\d+\.\d+\.\d+\.\d+)'  # custom root pattern
    ]

    try:
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as file:
            for line in file:
                for pattern in suspicious_patterns:
                    match = re.search(pattern, line)
                    if match:
                        print(f"[!] Suspicious activity: {line.strip()}\n")
    except FileNotFoundError:
        print(f"File not found: {log_path}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 log_analyzer.py <logfile>")
        sys.exit(1)
    analyze_log(sys.argv[1])