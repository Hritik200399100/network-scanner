# Python Network Scanner

A beginner-friendly TCP connect scanner for **authorized private lab networks**. It checks selected TCP ports, reports open ports, maps port numbers to common service names, and exports JSON/CSV reports.

## Features
- One private IPv4 address or CIDR range (maximum 256 addresses).
- TCP connect checks; no exploits, login attempts, payloads, or stealth functions.
- Configurable ports, timeout, and concurrency.
- Timestamped CSV and JSON reports.
- Uses Python standard library only.

## Requirements
Python 3.10+. Works on Kali Linux, Debian/Ubuntu, macOS, and Windows.

## Setup

### Clone this repository
```bash
git clone https://github.com/Hritik200399100/network-scanner.git
cd network-scanner
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:
```powershell
.venv\Scripts\Activate.ps1
```

## Usage
Scan a single private lab host with the default common ports:
```bash
python3 scanner.py 192.168.56.101
```

Scan a private lab subnet:
```bash
python3 scanner.py 192.168.56.0/24
```

Choose specific ports or a range:
```bash
python3 scanner.py 192.168.56.101 --ports 22,80,443,8080
python3 scanner.py 192.168.56.101 --ports 1-1024 --timeout 0.7 --workers 16
```

Reports are saved in `reports/` as timestamped JSON and CSV files.

## Run tests
```bash
python3 -m unittest discover -s tests -v
```

## Limitations and responsible use
Only scan systems and networks you own or have explicit permission to assess. This tool checks TCP connectivity; it does not establish that a service is vulnerable. A missing result may mean closed, filtered, or unreachable. Service labels come from the local operating system's service database and are not verified service banners. This is an educational tool, not a replacement for a professional assessment.


## Demonstration

The scanner was tested against a temporary HTTP server running on the local Kali Linux machine. It detected TCP port 8080 as open and generated JSON and CSV reports.

![Network Scanner localhost port detection demo](docs/network-scanner-demo.svg)
