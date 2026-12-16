# Kali Lab Scanner

An authorized, safety-focused TCP port scanner for local labs, VMs, Docker networks, and private RFC1918 ranges.

> **Only scan systems you own or have explicit written permission to test.** The tool rejects public IP addresses and public hostnames, limits CIDR ranges to 4096 addresses, and limits a scan to 1024 unique ports.

## Features

- Socket-based TCP scanning with no Python dependencies
- Optional Nmap integration
- Private IPv4 and IPv6 address validation
- Hostname validation before resolution
- CIDR and repeatable target support
- JSON, CSV, Markdown, and HTML reports
- Concurrency, timeout, banner, and port-range controls
- Docker Compose lab with Nginx, Redis, and FTP
- Unit tests and GitHub Actions CI

## Install

Prebuilt packages are available from the repository's **Releases** page:
Linux x86-64 `.deb` and AppImage packages, a Windows x86-64 `.exe` (and ZIP),
and a macOS executable `.tar.gz` for the runner's architecture. The standalone
binary includes Python but does not bundle Nmap; install Nmap separately to use
`--mode nmap`.

On Kali/Debian, install the `.deb` with:

```bash
sudo apt install ./kali-lab-scanner_VERSION_amd64.deb
```

Requirements for source installation: Python 3.10 or newer.

```bash
git clone <your-repository-url>
cd kali-lab-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Nmap mode requires Nmap:

```bash
sudo apt install nmap
```

## Quick start

```bash
# Scan localhost
labscan --target 127.0.0.1 --ports 22,80,443 --output reports/localhost.json

# Scan a private lab subnet
labscan --target 192.168.56.0/24 --ports 22,80,443,8080

# Scan with banners
labscan --target 127.0.0.1 --ports 80-85 --banner --output reports/banner.md

# Scan through Nmap
labscan --target 127.0.0.1 --ports 1-1024 --mode nmap --output reports/nmap.html
```

Each target must resolve exclusively to a private address. Public addresses such as `8.8.8.8` and hostnames that resolve publicly are rejected.

## Docker lab

Start an isolated 172.30.0.0/24 lab:

```bash
docker compose -f lab/docker-compose.yml up -d
docker compose -f lab/docker-compose.yml run --rm scanner
docker compose -f lab/docker-compose.yml down
```

The lab services are Nginx (`172.30.0.10:80`), Redis (`172.30.0.11:6379`), and FTP (`172.30.0.12:21`).

To inspect or run another report:

```bash
docker compose -f lab/docker-compose.yml run --rm scanner \
  --target 172.30.0.0/24 --ports 21,80,6379 --output /reports/custom.json
```

## CLI options

```text
-t, --target       Private IP, CIDR, or hostname; repeatable
-p, --ports        Ports or ranges, for example 22,80,443 or 1-1024
--timeout          Connection timeout, 0 through 10 seconds
--workers          Socket concurrency, 1 through 500
--mode             socket or nmap
--banner           Read small banners from open TCP sockets
--nmap-args        Extra arguments passed to Nmap
-o, --output       JSON, CSV, Markdown, or HTML output path
--format           Explicit format: json, csv, md, or html
```

## Reports

The output extension selects the format automatically:

| Extension | Format |
|---|---|
| `.json` | Machine-readable JSON |
| `.csv` | Spreadsheet-compatible CSV |
| `.md` | Markdown table |
| `.html` | Standalone HTML report |

Use an explicit `--format` when the output filename has no recognized suffix.

## Development

```bash
make install
make test
```

Run the test suite directly:

```bash
python3 -m pip install pytest
PYTHONPATH=src python3 -m pytest
```

## Safety and legal use

This scanner is designed for local and isolated lab infrastructure. It is not a substitute for authorization, asset inventory, or a change-management process. Do not route it toward hosting providers, third-party ranges, or systems outside your scope.
