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
```bash
git clone https://github.com/YOUR-USERNAME/network-scanner.git
cd network-scanner
python3 -m venv .venv
source .venv/bin/activate
```
Windows PowerShell activation: `.venv\\Scripts\\Activate.ps1`

## Examples
```bash
python3 scanner.py 192.168.56.101
python3 scanner.py 192.168.56.0/24
python3 scanner.py 192.168.56.101 --ports 22,80,443,8080
python3 scanner.py 192.168.56.101 --ports 1-1024 --timeout 0.7 --workers 16
```
Reports are saved in `reports/`.

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Limitations and responsible use
Only scan systems and networks you own or have explicit permission to assess. This tool only checks TCP connectivity; it does not establish that a service is vulnerable. A missing result may mean closed, filtered, or unreachable. Service labels come from the local OS service database and are not verified banners. This is an educational project, not a replacement for a professional assessment.
