# Port Status Checker

A beginner-friendly Python cybersecurity tool that checks whether TCP ports on a target host are **OPEN**, **CLOSED**, or **FILTERED/UNREACHABLE**. Built as an internship submission.

## Objective
Help students understand basic networking, sockets, and how systems communicate over the network, by building a small but practical port scanner using only Python's standard library.

## Features
- Check a single port or many ports at once
- Supports comma lists (`20,21,22,80`) and ranges (`1-1000`)
- Fast multi-threaded scanning
- Hostname-to-IP resolution
- Configurable timeout
- Response time per port
- Service name lookup for well-known ports
- Optional banner grabbing on open ports
- Colored terminal output (OPEN / CLOSED / FILTERED)
- Save reports as `scan_report.txt` or `scan_report.csv`
- Friendly interactive menu **and** full `argparse` CLI
- Safe error handling for invalid hosts, ports, timeouts

## Technologies Used
- Python 3.8+
- Standard library only: `socket`, `datetime`, `csv`, `argparse`, `threading`, `concurrent.futures`

## Installation
```bash
git clone <your-repo-url>
cd Port-Status-Checker
python -m pip install -r requirements.txt   # no external deps, kept for convention
```

## How to Run

### Interactive menu (recommended for beginners)
```bash
python port_checker.py
```

### Command line
```bash
# Single port
python port_checker.py scanme.nmap.org -p 80

# Multiple ports
python port_checker.py scanme.nmap.org -p 22,80,443

# Port range with report
python port_checker.py 127.0.0.1 -p 1-1024 -T 100 -o txt

# Banner grabbing + quiet mode (show only OPEN)
python port_checker.py example.com -p 1-1000 -b -q -o csv
```

### CLI options
| Flag | Description |
|------|-------------|
| `host` | Target hostname or IP |
| `-p, --ports` | Port spec: `80`, `22,80,443`, `1-1000` |
| `-t, --timeout` | Per-port timeout in seconds (default 2) |
| `-T, --threads` | Worker threads (default 50) |
| `-b, --banner` | Try banner grabbing on open ports |
| `-o, --output` | Save report: `txt` or `csv` |
| `-q, --quiet` | Print only OPEN ports |

## Sample Output
```
========================================================
            PORT  STATUS  CHECKER
        Cybersecurity Internship Project
========================================================

Target  : scanme.nmap.org (45.33.32.156)
Ports   : 4   Timeout: 2.0s   Threads: 50

  [OPEN]     Port 22     SSH             45.21 ms
  [OPEN]     Port 80     HTTP            48.10 ms
  [CLOSED]   Port 23     Telnet          12.34 ms
  [FILTERED] Port 31337  Unknown       2000.00 ms

Done in 2.06s - 2/4 OPEN
Report saved to scan_report.txt
```

## Learning Outcomes
- Working with TCP sockets in Python
- Understanding port states (OPEN / CLOSED / FILTERED)
- DNS resolution
- Multi-threading with `ThreadPoolExecutor`
- CLI design with `argparse`
- Writing structured reports (TXT / CSV)
- Clean modular Python code

## Future Enhancements
- UDP port scanning
- OS / service fingerprinting
- Export to JSON / HTML
- IPv6 support
- Rate-limiting and stealth modes

## Screenshots
Place screenshots in `screenshots/`:
- `output1.png` - interactive menu
- `output2.png` - CLI scan with report saved

## GitHub Upload Steps
```bash
git init
git add .
git commit -m "Initial commit - Port Status Checker"
git branch -M main
git remote add origin https://github.com/<you>/Port-Status-Checker.git
git push -u origin main
```

## Disclaimer
Use this tool only on hosts you own or have **explicit permission** to scan. Unauthorized scanning may be illegal.
