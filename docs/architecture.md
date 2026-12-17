# NetVulnScan architecture

```mermaid
flowchart TD
  A["Private IPv4 target / CIDR"] --> B["Validate scope and range size"]
  B --> C{"Selected engine"}
  C -->|Python| D["Bounded TCP connect checks"]
  C -->|Nmap| E["Nmap TCP connect + light service detection"]
  D --> F["Normalize open-service records"]
  E --> F
  F --> G["Port-based heuristic review items"]
  G --> H["JSON, CSV and HTML reports"]
```

## Safety boundaries
- Private, loopback, or link-local IPv4 targets only.
- Maximum 256 target addresses and 256 TCP ports.
- Bounded concurrency and timeout values.
- Nmap mode uses TCP connect and light version detection only; no NSE scripts.
- No exploitation, credential attacks, UDP scans, or firewall evasion.

## Interpretation
An open port is an exposed service, not proof of a vulnerability. Current review rules flag selected services that commonly warrant additional review (such as Telnet, FTP, SMB, RDP, and VNC). These are heuristic prompts, not CVE matches or CVSS scores. Verify configuration and vendor advisories manually.
