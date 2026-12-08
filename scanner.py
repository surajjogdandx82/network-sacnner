#!/usr/bin/env python3

import ipaddress
import socket
import subprocess
import csv
import sys

# Common ports and services
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP Proxy"
}


# Active devices शोधणे
def discover_devices(network):

    print("\n[*] Active devices शोधत आहे...")

    result = subprocess.run(
        ["nmap", "-sn", "-oG", "-", str(network)],
        capture_output=True,
        text=True,
        timeout=120
    )

    if result.returncode != 0:
        print("Nmap Error:", result.stderr)
        return []

    devices = []

    for line in result.stdout.splitlines():

        if "Status: Up" in line:
            parts = line.split()
            ip = parts[1]
            devices.append(ip)

    return sorted(set(devices), key=ipaddress.ip_address)


# Open ports शोधणे
def scan_ports(ip):

    print(f"\n[*] Scanning IP: {ip}")

    open_ports = []

    for port, service in COMMON_PORTS.items():

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(0.4)

        try:

            result = sock.connect_ex((ip, port))

            if result == 0:

                print(f"[OPEN] {port} - {service}")

                open_ports.append((port, service))

        except OSError:
            pass

        finally:
            sock.close()

    return open_ports


# CSV Report तयार करणे
def save_report(results):

    filename = "scan_report.csv"

    with open(filename, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "IP Address",
            "Open Port",
            "Service"
        ])

        for ip, ports in results.items():

            if ports:

                for port, service in ports:

                    writer.writerow([
                        ip,
                        port,
                        service
                    ])

            else:

                writer.writerow([
                    ip,
                    "None",
                    "No common ports open"
                ])

    print(f"\n[+] Report Saved: {filename}")


# Main Function
def main():

    print("=" * 45)
    print("       PYTHON NETWORK SCANNER")
    print("=" * 45)

    if len(sys.argv) != 2:

        print("Usage: python3 scanner.py 192.168.1.0/24")
        return

    try:

        network = ipaddress.ip_network(
            sys.argv[1],
            strict=False
        )

        if not network.is_private:

            print("फक्त Private Network वापरा.")
            return

        if network.num_addresses > 256:

            print("Maximum 256 addresses allowed.")
            return

    except ValueError:

        print("Invalid Network Address.")
        return

    try:

        devices = discover_devices(network)

        print(f"\n[+] Active Devices: {len(devices)}")

        results = {}

        for ip in devices:

            results[ip] = scan_ports(ip)

        save_report(results)

        print("\n[+] Scan Completed Successfully!")

    except FileNotFoundError:

        print("Nmap इन्स्टॉल केलेले नाही.")

    except subprocess.TimeoutExpired:

        print("Nmap Scan Timeout.")

    except KeyboardInterrupt:

        print("\nScan बंद केला.")


if __name__ == "__main__":
    main()

