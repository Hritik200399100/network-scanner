# NetVulnScan — Network Assessment & Reporting Tool

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
[![Python CI](https://github.com/Hritik200399100/network-scanner/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Hritik200399100/network-scanner/actions/workflows/tests.yml)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-informational)
![License](https://img.shields.io/badge/License-MIT-green)
![Scope](https://img.shields.io/badge/Use-Authorized%20Labs-orange)

NetVulnScan is a Python tool for low-impact TCP service discovery and network assessment in authorized private IPv4 lab environments. It supports a standard-library TCP connect engine and optional Nmap light service detection, then generates JSON, CSV, and HTML reports.

## Features

- Private, loopback, and link-local IPv4 target validation.
- Maximum 256 target addresses and 256 selected TCP ports.
- Python TCP connect scanning with bounded concurrency.
- Optional Nmap TCP connect and light service/version detection.
- Heuristic review prompts for selected commonly sensitive services.
- Timestamped JSON, CSV, and HTML reports.
- Automated unit tests and GitHub Actions CI.

## Important interpretation

This is a **network service assessment tool**, not an automated vulnerability confirmation engine. An open port or detected service does not prove a CVE exists. Heuristic review items are not CVE matches and do not carry CVSS scores. Confirm findings manually against service configuration and authoritative vendor advisories.

## Requirements

- Python 3.10 or newer.
- Kali Linux, Debian/Ubuntu, macOS, or Windows for the Python engine.
- Nmap is optional and required only for `--engine nmap`.

## Setup

```bash
git clone https://github.com/Hritik200399100/network-scanner.git
cd network-scanner
python3 -m venv .venv
source .venv/bin/activate
python -m unittest discover -s tests -v
```

Install Nmap on Kali Linux for Nmap mode:

```bash
sudo apt update
sudo apt install nmap
```

## Usage

Only scan systems and networks you own or have explicit permission to assess.

Python TCP connect scan of a lab host:

```bash
python scanner.py 192.168.56.101 --ports 22,80,443,8080
```

Scan a small private lab subnet:

```bash
python scanner.py 192.168.56.0/24 --ports 22,80,443
```

Use Nmap light service detection:

```bash
python scanner.py 192.168.56.101 --engine nmap --ports 22,80,443
```

Set timeout, worker count, and report directory:

```bash
python scanner.py 192.168.56.101 --timeout 0.8 --workers 12 --output reports
```

Reports are saved in `reports/` by default. Generated reports are ignored by Git.

## Report contents

- Target and scan metadata.
- Open TCP ports and service labels.
- Product/version details when returned by Nmap.
- Heuristic review prompts with evidence and recommendations.
- Explicit limitations to avoid presenting port exposure as a confirmed vulnerability.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the workflow diagram and safety boundaries.

## Testing

```bash
python -m unittest discover -s tests -v
```

## Limitations

- TCP only; no UDP scanning.
- Python engine service labels come from the local service database, not verified banners.
- Nmap service detection can be imperfect and is not a vulnerability test.
- No CVE/CVSS matching, exploit checks, authentication attempts, NSE scripts, crawling, or firewall evasion.
- A port not reported open may be closed, filtered, or unreachable.

## Responsible use

Only assess systems and networks you own or have explicit permission to test. The tool enforces conservative private IPv4 scope limits, but these controls do not replace authorization.

## License

MIT License. See [LICENSE](LICENSE).
