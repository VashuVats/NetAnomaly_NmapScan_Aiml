# Multi-tool recon

nmap alone is slow on large port ranges and only shows what it sees right now. This folder runs
several scanners, then merges their output into one de-duplicated result.

| Stage | Tools | What it adds |
|---|---|---|
| Discovery (parallel) | naabu, RustScan, masscan | Fast open-port discovery. Each tool misses different ports (rate limits, filtering), so the union is more complete. |
| Fingerprint | nmap `-sV` | Service, product, version and CPE, run **only on the ports found above**, so a full 65,535-port scan finishes in minutes instead of hours. |
| Web | httpx (ProjectDiscovery) | Status code, page title, web server and tech stack for every open port that speaks HTTP. |
| Vulnerabilities (opt-in) | nuclei | Template-based checks on the web services. It sends real attack payloads, so it is off unless you ask for it. |
| Subdomains (script only, opt-in) | subfinder + dnsx | More hosts for a domain target. |
| Passive | Shodan API | What Shodan's crawlers have seen: banners, old versions, org/ASN, CVEs, ports that are not open to you right now. |

Tools that are not installed are skipped and listed in the result, so everything still works with only nmap.

## How the merge works (`aggregate.js`)

- **One row per host and port.** If naabu, RustScan, masscan, nmap and Shodan all report 22/tcp, you get one row with `sources: [nmap, shodan, masscan, naabu, rustscan]`.
- **Confidence.** `high` = two or more live tools agree, `medium` = one live tool, `low` = Shodan only.
- **State.** `open` if any live tool saw it open. Ports only Shodan lists are `reported` (seen in the past, not confirmed now) and are not counted as open. If tools disagree (RustScan open, nmap filtered) the port is marked `disputed`.
- **Best details win.** Service/version come from nmap first, then Shodan, httpx, masscan banners. If nmap and Shodan report different versions, both are kept in `versionHistory` (often Shodan saw an older, more vulnerable version).
- **CPEs** from live tools are used for the NVD/KEV/EPSS lookups; Shodan CPEs are only used when no live tool found a version.
- **Findings** from nuclei and Shodan are merged by CVE id, so a CVE reported by both shows once with both sources.
- `stats` reports `rawPortObservations`, `uniquePorts` and `duplicatesRemoved`.

## Use it from the web app

Pick **Multi-tool** as the scan type. Options: all 65,535 ports, nuclei checks, and an extra Shodan search query.
The form shows which tools are installed on the backend machine (`GET /api/scan/tools`).

## Use it from the shell

```bash
cd Nmap_AI/backend
./recon/multiscan.sh -t scanme.nmap.org                 # top ports, all installed tools
sudo ./recon/multiscan.sh -t 192.168.1.0/24 -f          # every port (masscan needs root)
./recon/multiscan.sh -t example.com -s -v               # + subdomains + nuclei
./recon/multiscan.sh -t example.com -q 'ssl.cert.subject.cn:"example.com"'   # + Shodan search
./recon/multiscan.sh -t 10.10.10.5 -x masscan,rustscan  # skip some tools
```

It writes every tool's raw output to `<outdir>/raw/`, then `aggregated.json` (same shape as the web
app's result) and `report.txt`. You can re-run only the merge with `node recon/cli.js <outdir> <target>`.

## Shodan key

Put it in `Nmap_AI/.env` (never commit it):

```
SHODAN_API_KEY=your_key
```

Host lookups (`/shodan/host/{ip}`) are only done for public IPs, one per second, at most
`SHODAN_MAX_HOSTS` (16) per scan. A search query (`-q` / the form field) uses query credits.
Without a key the app still uses the free Shodan InternetDB during the vulnerability check.

## Installing the tools (Kali / Ubuntu)

```bash
sudo apt install nmap masscan
# Go tools from ProjectDiscovery (need Go 1.21+)
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest     # needs libpcap-dev
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
# RustScan: download the .deb from https://github.com/RustScan/RustScan/releases
```

On Kali, `httpx` may be the Python HTTP client. Set `HTTPX_BIN=$HOME/go/bin/httpx`.
On Windows, naabu, httpx, nuclei and nmap have Windows builds; masscan and RustScan work best in WSL.

Only scan systems you own or have written permission to test.
