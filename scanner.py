#!/usr/bin/env python3
"""Network assessment scanner for explicitly authorized private IPv4 labs.

Uses a conservative TCP connect scan. Optional Nmap service detection is
limited to -sT/-sV --version-light; no NSE scripts or exploitation.
"""
import argparse
import csv
import ipaddress
import json
import shutil
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from html import escape
from pathlib import Path

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 8080, 8443]
INSECURE_PORTS = {
    21: ("FTP", "FTP commonly transmits credentials and data without encryption."),
    23: ("Telnet", "Telnet is unencrypted; prefer SSH."),
    110: ("POP3", "POP3 may transmit credentials without transport encryption."),
    143: ("IMAP", "IMAP should be protected with TLS."),
    445: ("SMB", "Restrict SMB exposure to trusted network segments and keep it patched."),
    3389: ("RDP", "Restrict remote desktop access and require strong authentication and network controls."),
    5900: ("VNC", "Restrict remote desktop exposure and use secure tunnelling."),
}

def parse_targets(value):
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc))
    if not isinstance(net, ipaddress.IPv4Network) or not (
        net.is_private or net.is_loopback or net.is_link_local
    ):
        raise argparse.ArgumentTypeError("Only private, loopback, or link-local IPv4 targets are allowed.")
    count = net.num_addresses if net.prefixlen >= 31 else max(0, net.num_addresses - 2)
    if count > 256:
        raise argparse.ArgumentTypeError("Maximum target range is 256 addresses.")
    return [str(x) for x in net.hosts()] if net.prefixlen < 31 else [str(x) for x in net]

def parse_ports(value):
    ports = set()
    try:
        for item in value.split(","):
            if "-" in item:
                start, end = map(int, item.split("-", 1))
                if start > end:
                    raise ValueError()
                ports.update(range(start, end + 1))
            else:
                ports.add(int(item))
    except ValueError:
        raise argparse.ArgumentTypeError("Use ports like 22,80,443 or 1-1024.")
    if not ports or min(ports) < 1 or max(ports) > 65535 or len(ports) > 256:
        raise argparse.ArgumentTypeError("Choose 1-256 valid TCP ports (1-65535).")
    return sorted(ports)

def risk_for_port(port):
    if port in INSECURE_PORTS:
        name, reason = INSECURE_PORTS[port]
        return {"severity": "Review", "title": f"{name} service exposure",
                "evidence": f"TCP port {port} is open.",
                "recommendation": reason,
                "confidence": "Informational; configuration not verified"}
    return None

def check_port(host, port, timeout):
    started = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return None
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"
        return {"host": host, "port": port, "protocol": "tcp", "state": "open",
                "service": service, "product": None, "version": None,
                "response_ms": round((time.perf_counter() - started) * 1000, 2)}
    except OSError:
        return None

def python_scan(hosts, ports, timeout, workers):
    total = len(hosts) * len(ports)
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(check_port, host, port, timeout)
                for host in hosts for port in ports]
        for future in as_completed(jobs):
            item = future.result()
            if item:
                results.append(item)
    return sorted(results, key=lambda row: (ipaddress.ip_address(row["host"]), row["port"]))

def nmap_scan(target, ports, timeout):
    binary = shutil.which("nmap")
    if not binary:
        raise RuntimeError("Nmap was not found. Install it with: sudo apt install nmap")
    command = [binary, "-sT", "-sV", "--version-light", "-T3", "--max-retries", "1",
               "--host-timeout", f"{max(10, int(timeout * 100))}s",
               "-p", ",".join(map(str, ports)), "-oX", "-", target]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=max(30, len(ports) * 2 + 30))
    if completed.returncode not in (0, 1):
        raise RuntimeError(completed.stderr.strip() or "Nmap scan failed.")
    root = ET.fromstring(completed.stdout)
    results = []
    for host in root.findall("host"):
        address = host.find("address")
        if address is None:
            continue
        ip = address.get("addr")
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            results.append({
                "host": ip, "port": int(port.get("portid")), "protocol": port.get("protocol"),
                "state": "open",
                "service": service.get("name", "unknown") if service is not None else "unknown",
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None,
                "response_ms": None
            })
    return sorted(results, key=lambda row: (ipaddress.ip_address(row["host"]), row["port"]))

def build_findings(results):
    findings = []
    for row in results:
        finding = risk_for_port(row["port"])
        if finding:
            findings.append({"host": row["host"], "port": row["port"], **finding})
    return findings

def write_reports(report, output):
    output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = output / f"assessment-{stamp}"
    json_path, csv_path, html_path = (base.with_suffix(ext) for ext in (".json", ".csv", ".html"))
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        fields = ["host", "port", "protocol", "state", "service", "product", "version", "response_ms"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(report["open_services"])
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(str(row.get(k) or ''))}</td>"
        for k in ("host", "port", "protocol", "service", "product", "version")) + "</tr>"
        for row in report["open_services"]
    ) or '<tr><td colspan="6">No open services detected</td></tr>'
    finding_html = "".join(
        f"<li><strong>{escape(f['severity'])}: {escape(f['title'])}</strong> — "
        f"{escape(f['host'])}:{f['port']}<br>{escape(f['evidence'])}<br>"
        f"Recommendation: {escape(f['recommendation'])}</li>" for f in report["findings"]
    ) or "<li>No heuristic review items generated.</li>"
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Network Assessment Report</title><style>
body{{font:15px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#18212b}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccd3da;padding:.5rem;text-align:left}}
th{{background:#edf2f7}}code{{background:#f2f4f6;padding:.2rem}}
</style></head><body><h1>Network Assessment Report</h1>
<p><b>Target:</b> {escape(report['target'])} | <b>Engine:</b> {escape(report['engine'])}</p>
<p><b>Generated (UTC):</b> {escape(report['created_utc'])} |
<b>Open services:</b> {len(report['open_services'])}</p>
<h2>Open services</h2><table><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th><th>Product</th><th>Version</th></tr>{rows}</table>
<h2>Review items (heuristics, not confirmed vulnerabilities)</h2><ul>{finding_html}</ul>
<p><b>Limitations:</b> Port exposure and service identification do not prove a vulnerability.
No CVE match, exploit validation, UDP scanning, or NSE scripts are performed.</p></body></html>"""
    html_path.write_text(html, encoding="utf-8")
    return json_path, csv_path, html_path

def main():
    parser = argparse.ArgumentParser(description="Low-impact assessment of authorized private IPv4 lab targets.")
    parser.add_argument("target", help="Private IPv4 address or CIDR, e.g. 192.168.56.0/24")
    parser.add_argument("-p", "--ports", type=parse_ports, default=DEFAULT_PORTS)
    parser.add_argument("--engine", choices=("python", "nmap"), default="python")
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("-w", "--workers", type=int, default=16)
    parser.add_argument("-o", "--output", type=Path, default=Path("reports"))
    args = parser.parse_args()
    try:
        hosts = parse_targets(args.target)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    if not 0.1 <= args.timeout <= 5:
        parser.error("--timeout must be between 0.1 and 5 seconds.")
    if not 1 <= args.workers <= 32:
        parser.error("--workers must be between 1 and 32.")
    print("[!] Authorized private, loopback, or link-local IPv4 lab targets only.")
    print(f"[*] Target range: {len(hosts)} host(s); {len(args.ports)} TCP port(s).")
    try:
        results = (nmap_scan(args.target, args.ports, args.timeout) if args.engine == "nmap"
                   else python_scan(hosts, args.ports, args.timeout, args.workers))
    except (RuntimeError, subprocess.TimeoutExpired, ET.ParseError) as exc:
        parser.error(str(exc))
    findings = build_findings(results)
    report = {"tool": "NetVulnScan", "version": "2.0.0",
              "created_utc": datetime.now(timezone.utc).isoformat(),
              "target": args.target, "engine": args.engine,
              "ports_checked": args.ports, "open_service_count": len(results),
              "open_services": results, "findings": findings,
              "scope": "Authorized private/loopback/link-local IPv4 labs only",
              "limitations": ["Heuristic review items are not confirmed vulnerabilities.",
                              "No CVE matching, exploitation, UDP scanning, or NSE scripts."]}
    paths = write_reports(report, args.output)
    print(f"[+] Open services: {len(results)} | Review items: {len(findings)}")
    for path in paths:
        print(f"[+] Report: {path}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
