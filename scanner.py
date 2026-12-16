#!/usr/bin/env python3
"""Cautious TCP scanner for authorized private IPv4 lab networks."""
import argparse, csv, ipaddress, json, socket, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_PORTS = [21,22,23,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443]

def parse_targets(value):
    try: net = ipaddress.ip_network(value, strict=False)
    except ValueError as e: raise argparse.ArgumentTypeError(str(e))
    if not isinstance(net, ipaddress.IPv4Network) or not (net.is_private or net.is_loopback or net.is_link_local):
        raise argparse.ArgumentTypeError("Only private, loopback, or link-local IPv4 targets are allowed.")
    # Check the address count BEFORE expanding the network into a list.
    # This prevents huge CIDR ranges (for example /8) from exhausting memory.
    host_count = net.num_addresses if net.prefixlen >= 31 else max(0, net.num_addresses - 2)
    if host_count > 256:
        raise argparse.ArgumentTypeError("Maximum target range is 256 addresses.")
    hosts = [str(x) for x in net.hosts()] if net.prefixlen < 31 else [str(x) for x in net]
    return hosts

def parse_ports(value):
    ports=set()
    try:
        for item in value.split(","):
            if "-" in item:
                a,b=map(int,item.split("-",1))
                if a>b: raise ValueError()
                ports.update(range(a,b+1))
            else: ports.add(int(item))
    except ValueError: raise argparse.ArgumentTypeError("Use ports like 22,80,443 or 1-1024.")
    if not ports or min(ports)<1 or max(ports)>65535 or len(ports)>256:
        raise argparse.ArgumentTypeError("Choose 1-256 valid TCP ports (1-65535).")
    return sorted(ports)

def check(host, port, timeout):
    start=time.perf_counter()
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host,port)) != 0: return None
        try: service=socket.getservbyport(port,"tcp")
        except OSError: service="unknown"
        return {"host":host,"port":port,"state":"open","service":service,
                "response_ms":round((time.perf_counter()-start)*1000,2)}
    except OSError: return None

def main():
    p=argparse.ArgumentParser(description="TCP scanner for authorized private lab networks.")
    p.add_argument("target",help="Private IPv4 address/CIDR, e.g. 192.168.56.0/24")
    p.add_argument("-p","--ports",type=parse_ports,default=DEFAULT_PORTS)
    p.add_argument("--timeout",type=float,default=0.5)
    p.add_argument("-w","--workers",type=int,default=16)
    p.add_argument("-o","--output",type=Path,default=Path("reports"))
    a=p.parse_args()
    try: hosts=parse_targets(a.target)
    except argparse.ArgumentTypeError as e: p.error(str(e))
    if not 0.1<=a.timeout<=5: p.error("--timeout must be between 0.1 and 5 seconds.")
    if not 1<=a.workers<=32: p.error("--workers must be between 1 and 32.")
    print("[!] Scan only systems/networks you own or have explicit permission to test.")
    total=len(hosts)*len(a.ports); results=[]
    print(f"[*] Checking {len(hosts)} host(s), {len(a.ports)} port(s), {total} TCP checks.")
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        jobs=[pool.submit(check,h,port,a.timeout) for h in hosts for port in a.ports]
        for i,f in enumerate(as_completed(jobs),1):
            r=f.result()
            if r:
                results.append(r); print(f"[+] {r['host']}:{r['port']}/tcp OPEN ({r['service']})")
            if i%max(1,total//20)==0 or i==total: print(f"[*] Progress {i}/{total}")
    results.sort(key=lambda x:(ipaddress.ip_address(x["host"]),x["port"]))
    a.output.mkdir(parents=True,exist_ok=True)
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base=a.output/f"scan-{stamp}"
    report={"tool":"Python Network Scanner","created_utc":datetime.now(timezone.utc).isoformat(),
            "target":a.target,"ports_checked":a.ports,"open_port_count":len(results),"results":results}
    jp=base.with_suffix(".json"); cp=base.with_suffix(".csv")
    jp.write_text(json.dumps(report,indent=2),encoding="utf-8")
    with cp.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["host","port","state","service","response_ms"]); w.writeheader(); w.writerows(results)
    print(f"[+] Done: {len(results)} open port(s). Reports: {jp} and {cp}")
    return 0

if __name__=="__main__": raise SystemExit(main())
