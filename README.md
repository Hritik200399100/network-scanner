# Python Network Scanner

A lightweight Python TCP port scanner for learning network reconnaissance in **authorized private lab environments**. It checks selected TCP ports, reports reachable services, and exports timestamped JSON and CSV results.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-informational)
![License](https://img.shields.io/badge/License-MIT-green)
![Scope](https://img.shields.io/badge/Use-Authorized%20Labs-orange)

## Demonstration

The scanner was tested against a temporary HTTP server running on the local Kali Linux machine. It detected TCP port 8080 as open and generated JSON and CSV reports.

![Network Scanner localhost port detection demo](docs/network-scanner-demo.svg)

## Features

- **Private IPv4 target validation:** accepts a single private address or CIDR range, with a maximum of 256 addresses.
- **TCP connect scanning:** checks selected TCP ports for successful connections.
- **Service-name lookup:** maps open port numbers to common service names using the local operating system service database.
- **Configurable scans:** choose ports, connection timeout, and worker count.
- **Progress feedback:** displays scan progress and detected open ports.
- **Structured reporting:** exports timestamped JSON and CSV reports.
- **No third-party dependencies:** built with the Python standard library.

## Project structure

```text
network-scanner/
├── scanner.py
├── tests/
│   └── test_scanner.py
├── docs/
│   └── network-scanner-demo.svg
├── reports/                 # generated locally; not committed
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Requirements

- Python 3.10 or newer
- Kali Linux, Debian/Ubuntu, macOS, or Windows

## Installation

Clone the repository:

```bash
git clone https://github.com/Hritik200399100/network-scanner.git
cd network-scanner
```

Create and activate a virtual environment on Kali Linux or other Linux distributions:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\\Scripts\\Activate.ps1
```

There are no external Python packages to install.

## Usage

Scan one private lab host using the default common TCP ports:

```bash
python3 scanner.py 192.168.56.101
```

Scan a small private lab subnet:

```bash
python3 scanner.py 192.168.56.0/24
```

Scan selected ports:

```bash
python3 scanner.py 192.168.56.101 --ports 22,80,443,8080
```

Scan a port range with custom timeout and concurrency:

```bash
python3 scanner.py 192.168.56.101 --ports 1-1024 --timeout 0.7 --workers 16
```

Choose a custom report directory:

```bash
python3 scanner.py 192.168.56.101 --ports 22,80,443 --output my-reports
```

Reports are saved as timestamped `.json` and `.csv` files in the selected output directory (default: `reports/`).

## Run automated tests

```bash
python3 -m unittest discover -s tests -v
```

The project's six input-validation tests cover port parsing, port ranges, invalid ports, private targets, public-target rejection, and oversized CIDR rejection.

## How it works

1. Validates the target as a private, loopback, or link-local IPv4 address/range.
2. Checks the target-range size before expanding addresses.
3. Creates TCP connection checks for each selected host and port.
4. Records successful connections as open ports.
5. Sorts results and writes JSON and CSV reports.

## Limitations

- This is a TCP connect scanner, not a vulnerability scanner.
- It does not perform UDP scanning, service-banner grabbing, operating-system fingerprinting, exploitation, authentication attempts, or firewall evasion.
- Service labels are inferred from the local OS service database and are not verified application banners or versions.
- A port with no successful connection is omitted; it may be closed, filtered, or unreachable.
- Results depend on network reachability, host firewall rules, and the chosen timeout.

## Responsible use

**Only scan systems and networks you own or have explicit permission to assess.** The scanner includes conservative target and concurrency limits for educational lab use. Do not use it to scan public or third-party systems without authorization.

## Learning outcomes

TCP/IP fundamentals, IPv4/CIDR notation, TCP ports, Python socket programming, concurrency, input validation, automated testing, and structured security reporting.

## License

MIT License. See [LICENSE](LICENSE).
