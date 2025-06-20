# 🔍 Log Analyzer for Suspicious Activities

A command-line tool to scan Linux system log files for suspicious activities like failed login attempts, brute-force SSH attacks, and unauthorized access.

## 🛠 Tools Used
- Python
- Regex
- Bash
- Linux log files (`auth.log`, `syslog`, etc.)

## 🚀 How it Works
This CLI tool parses Linux logs to identify suspicious behavior. It uses regex filters to extract entries such as:
- Failed login attempts
- SSH brute-force attempts
- Root login from unknown IPs

The tool generates a summary report that helps security analysts to respond quickly.

## 📂 Usage
```bash
python3 log_analyzer.py /var/log/auth.log
```

## 🧪 Sample Output
```
[!] Failed logins from IP: 192.168.1.10
[!] Possible brute-force from: 10.0.0.5
[!] Root login detected from unknown IP: 172.16.0.3
```

## 📜 License
This project is licensed under the MIT License.