"""
Port Status Checker
-------------------
A beginner-friendly cybersecurity tool that checks whether TCP ports
on a target host are OPEN, CLOSED, or FILTERED/UNREACHABLE.

Author : Internship Project
Python : 3.8+
Modules: socket, datetime, csv, argparse, threading, concurrent.futures
"""

import socket
import csv
import argparse
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ----------------------------- Colors (ANSI) ----------------------------- #
class C:
    R = "\033[91m"   # red
    G = "\033[92m"   # green
    Y = "\033[93m"   # yellow
    B = "\033[94m"   # blue
    M = "\033[95m"   # magenta
    C = "\033[96m"   # cyan
    W = "\033[97m"   # white
    BOLD = "\033[1m"
    END = "\033[0m"

# Common service names for well-known ports
COMMON_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-TLS",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

print_lock = threading.Lock()


def banner():
    """Print a nice program banner."""
    print(f"{C.C}{C.BOLD}")
    print("=" * 56)
    print("            PORT  STATUS  CHECKER")
    print("        Cybersecurity Internship Project")
    print("=" * 56)
    print(f"{C.END}")


def resolve_host(host: str):
    """Resolve hostname to IP address. Returns (ip, error)."""
    try:
        ip = socket.gethostbyname(host)
        return ip, None
    except socket.gaierror as e:
        return None, f"Could not resolve hostname: {e}"


def validate_port(port) -> bool:
    """Return True if port is a valid TCP port (1-65535)."""
    try:
        p = int(port)
        return 1 <= p <= 65535
    except (TypeError, ValueError):
        return False


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Attempt a tiny banner grab from an open port. Best-effort."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            # Send a generic probe for HTTP-style services
            if port in (80, 8080, 8000):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(128)
            return data.decode(errors="ignore").strip().split("\n")[0]
    except Exception:
        return ""


def check_port(host: str, port: int, timeout: float = 2.0, do_banner: bool = False) -> dict:
    """
    Check a single TCP port.
    Returns a dict: {port, status, service, response_ms, banner}
    """
    service = COMMON_SERVICES.get(port, "Unknown")
    result = {"port": port, "status": "CLOSED", "service": service,
              "response_ms": 0.0, "banner": ""}

    start = datetime.now()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((host, port))
        elapsed = (datetime.now() - start).total_seconds() * 1000
        result["response_ms"] = round(elapsed, 2)

        if code == 0:
            result["status"] = "OPEN"
            if do_banner:
                result["banner"] = grab_banner(host, port, timeout)
        else:
            # 11 / 10035 / 111 etc. typically mean closed-or-filtered
            result["status"] = "CLOSED"
    except socket.timeout:
        result["status"] = "FILTERED"
    except OSError as e:
        result["status"] = f"ERROR ({e.errno})"
    return result


def parse_ports(ports_str: str):
    """
    Parse a port specification string into a sorted list of unique ints.
    Supports:  "80"   "20,21,22"   "1-100"   "22,80,1000-1010"
    """
    ports = set()
    for chunk in ports_str.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            if not (validate_port(a) and validate_port(b)):
                raise ValueError(f"Invalid port range: {chunk}")
            lo, hi = sorted([int(a), int(b)])
            ports.update(range(lo, hi + 1))
        else:
            if not validate_port(chunk):
                raise ValueError(f"Invalid port: {chunk}")
            ports.add(int(chunk))
    return sorted(ports)


def color_status(status: str) -> str:
    if status == "OPEN":     return f"{C.G}{C.BOLD}[OPEN]    {C.END}"
    if status == "CLOSED":   return f"{C.R}[CLOSED]  {C.END}"
    if status == "FILTERED": return f"{C.Y}[FILTERED]{C.END}"
    return f"{C.M}[{status}]{C.END}"


def scan(host: str, ports, timeout: float = 2.0,
         threads: int = 50, do_banner: bool = False, quiet: bool = False):
    """Scan a list of ports concurrently and return a list of results."""
    results = []

    def worker(p):
        r = check_port(host, p, timeout, do_banner)
        with print_lock:
            if not quiet or r["status"] == "OPEN":
                extra = f"  {r['banner']}" if r["banner"] else ""
                print(f"  {color_status(r['status'])} "
                      f"Port {r['port']:<6} {r['service']:<12} "
                      f"{r['response_ms']:>7.2f} ms{extra}")
        return r

    with ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as ex:
        futures = [ex.submit(worker, p) for p in ports]
        for f in as_completed(futures):
            results.append(f.result())

    results.sort(key=lambda x: x["port"])
    return results


def save_report(host: str, ip: str, results, fmt: str = "txt") -> str:
    """Save scan results to scan_report.txt or scan_report.csv."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if fmt == "csv":
        path = "scan_report.csv"
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Timestamp", "Host", "IP", "Port", "Service",
                        "Status", "Response (ms)", "Banner"])
            for r in results:
                w.writerow([ts, host, ip, r["port"], r["service"],
                            r["status"], r["response_ms"], r["banner"]])
    else:
        path = "scan_report.txt"
        with open(path, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write("            PORT STATUS CHECKER - SCAN REPORT\n")
            f.write("=" * 60 + "\n")
            f.write(f"Scan Time : {ts}\n")
            f.write(f"Target    : {host}  ({ip})\n")
            f.write(f"Ports     : {len(results)} scanned\n")
            f.write("-" * 60 + "\n")
            f.write(f"{'Port':<8}{'Service':<14}{'Status':<12}"
                    f"{'Time(ms)':<10}Banner\n")
            f.write("-" * 60 + "\n")
            for r in results:
                f.write(f"{r['port']:<8}{r['service']:<14}{r['status']:<12}"
                        f"{r['response_ms']:<10}{r['banner']}\n")
            open_count = sum(1 for r in results if r["status"] == "OPEN")
            f.write("-" * 60 + "\n")
            f.write(f"Summary: {open_count} open / {len(results)} scanned\n")
    return path


def interactive_menu():
    """Friendly menu for users who run the script with no arguments."""
    banner()
    while True:
        print(f"{C.C}Menu:{C.END}")
        print("  1) Check a single port")
        print("  2) Scan multiple ports (e.g. 20,21,22,80,443)")
        print("  3) Scan a port range (e.g. 1-100)")
        print("  4) Quit")
        choice = input(f"{C.B}Select an option [1-4]: {C.END}").strip()

        if choice == "4":
            print(f"{C.C}Goodbye!{C.END}")
            return
        if choice not in {"1", "2", "3"}:
            print(f"{C.R}Invalid choice.{C.END}\n")
            continue

        host = input("Enter Target IP or Hostname: ").strip()
        if not host:
            print(f"{C.R}Host cannot be empty.{C.END}\n")
            continue

        ip, err = resolve_host(host)
        if err:
            print(f"{C.R}{err}{C.END}\n")
            continue

        try:
            if choice == "1":
                p = input("Enter Port Number: ").strip()
                if not validate_port(p):
                    print(f"{C.R}Invalid port (1-65535).{C.END}\n")
                    continue
                ports = [int(p)]
            elif choice == "2":
                ports = parse_ports(input("Enter ports (comma list): ").strip())
            else:
                ports = parse_ports(input("Enter port range (a-b): ").strip())
        except ValueError as e:
            print(f"{C.R}{e}{C.END}\n")
            continue

        print(f"\n{C.C}Checking {len(ports)} port(s) on "
              f"{host} ({ip})...{C.END}\n")
        results = scan(host, ports, timeout=2.0, threads=50,
                       do_banner=(choice == "1"), quiet=False)

        open_count = sum(1 for r in results if r["status"] == "OPEN")
        print(f"\n{C.G}Scan complete: {open_count}/{len(results)} port(s) "
              f"OPEN.{C.END}")

        save = input("Save report? (t=txt / c=csv / n=no): ").strip().lower()
        if save in {"t", "c"}:
            path = save_report(host, ip, results,
                               fmt="csv" if save == "c" else "txt")
            print(f"{C.G}Report saved to {path}{C.END}\n")
        else:
            print()


def cli():
    p = argparse.ArgumentParser(
        description="Port Status Checker - check TCP ports on a host.")
    p.add_argument("host", nargs="?", help="Target hostname or IP")
    p.add_argument("-p", "--ports", default="20,21,22,23,25,53,80,110,143,443,3306,3389,8080",
                   help="Ports: '80' | '20,21,22' | '1-1000' | mix")
    p.add_argument("-t", "--timeout", type=float, default=2.0,
                   help="Per-port timeout in seconds (default 2.0)")
    p.add_argument("-T", "--threads", type=int, default=50,
                   help="Concurrent worker threads (default 50)")
    p.add_argument("-b", "--banner", action="store_true",
                   help="Attempt banner grabbing on open ports")
    p.add_argument("-o", "--output", choices=["txt", "csv"],
                   help="Save report as scan_report.txt or scan_report.csv")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Only print OPEN ports")
    return p.parse_args()


def main():
    args = cli()

    if not args.host:
        try:
            interactive_menu()
        except KeyboardInterrupt:
            print(f"\n{C.Y}Interrupted by user.{C.END}")
        return

    banner()
    ip, err = resolve_host(args.host)
    if err:
        print(f"{C.R}{err}{C.END}")
        return

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"{C.R}{e}{C.END}")
        return

    print(f"{C.C}Target  : {args.host} ({ip}){C.END}")
    print(f"{C.C}Ports   : {len(ports)}   "
          f"Timeout: {args.timeout}s   Threads: {args.threads}{C.END}\n")

    start = datetime.now()
    results = scan(args.host, ports, args.timeout, args.threads,
                   args.banner, args.quiet)
    elapsed = (datetime.now() - start).total_seconds()

    open_count = sum(1 for r in results if r["status"] == "OPEN")
    print(f"\n{C.G}{C.BOLD}Done in {elapsed:.2f}s - "
          f"{open_count}/{len(results)} OPEN{C.END}")

    if args.output:
        path = save_report(args.host, ip, results, fmt=args.output)
        print(f"{C.G}Report saved to {path}{C.END}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.Y}Scan aborted by user.{C.END}")
