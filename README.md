# ReconForge - Advanced Bug Bounty Reconnaissance & Vulnerability Intelligence Framework

[![ReconForge CI](https://github.com/bhanuteja05/ReconForge/actions/workflows/ci.yml/badge.svg)](https://github.com/bhanuteja05/ReconForge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

ReconForge is a Python-based, modular reconnaissance and vulnerability intelligence framework designed for penetration testers, AppSec engineers, and bug bounty hunters. It orchestrates external recon tools, applies heuristic false-positive filtering and risk scoring, and generates **HTML**, **JSON**, **Chart.js Dashboard**, and **SARIF 2.1.0** (GitHub Code Scanning compatible) reports.

> Quick offline demo (no external binaries or live targets required):
>
> ```bash
> python run.py demo.example.com --demo
> ```

## Architecture

```mermaid
flowchart LR
    Target["Target Domain<br/>(or --demo mode)"] --> Enum["Subdomain & DNS Enum<br/>(Subfinder / Amass / Assetfinder)"]
    Enum --> Probe["Live Host, Tech & Port Scan<br/>(HTTPX / Nmap / Gowitness)"]
    Probe --> Vuln["Vuln, Header, CORS & API Audit<br/>(Nuclei / FFUF / Takeover Checks)"]
    Vuln --> AI["Heuristic Risk Scoring &<br/>False-Positive Filter"]
    AI --> Out["HTML Report · JSON ·<br/>Chart.js Dashboard · SARIF 2.1.0"]
```

## Screenshots

| Attack Surface Risk Dashboard | Executive Security Report |
| :---: | :---: |
| ![ReconForge Attack Surface Dashboard](docs/screenshots/dashboard.png) | ![ReconForge Security Report](docs/screenshots/report.png) |

## Features

- **Subdomain Enumeration**: Aggregates results from `subfinder`, `amass`, and `assetfinder`.
- **DNS Intelligence**: Collects A, CNAME, MX, and TXT records and flags suspicious configurations.
- **Live Host Detection**: Uses `httpx` to identify active web servers.
- **Screenshot Capture**: Takes screenshots of live hosts using `gowitness`.
- **Technology Stack Detection**: Wappalyzer-style logic to infer server, framework, CMS, and language.
- **Port Scanning**: Uses `nmap` (JSON output) to identify open ports and services.
- **Vulnerability Scanning**: Runs `nuclei` templates and categorizes vulnerabilities by severity.
- **Directory & Endpoint Discovery**: Uses `ffuf` with wordlists for hidden paths.
- **Subdomain Takeover Checks**: Flags risky CNAMEs that may be takeover candidates.
- **API Endpoint Discovery**: Parses JavaScript files to identify hidden `/api` endpoints.
- **Dark Web / Breach Check (Pluggable)**: Placeholder integration point for breach data sources.
- **AI Intelligence Layer**:
  - Risk scoring per host
  - Heuristic false positive filtering
  - Critical attack surface identification
- **Reporting & Outputs**:
  - Professional HTML security report ([sample report](docs/sample_output/reconforge_report.html))
  - JSON export for automation
  - **SARIF 2.1.0 export** ([sample SARIF](docs/sample_output/reconforge_results.sarif)) for GitHub Code Scanning / DevSecOps CI integration
  - Visual attack-surface dashboard (Chart.js)
- **HTTP Security Header & CORS Auditor**:
  - Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, and risky `ACAO: *` + credentials policies
- **Nuclei NDJSON + JSON Support & Expanded Subdomain Takeover Checks**:
  - Supports Nuclei v3 JSON-Lines output, 9 cloud CNAME takeover providers, and optional `HIBP_API_KEY` breach checks
- **Offline Demo & Automated Testing**:
  - `--demo` simulation mode for safe local & CI verification
  - Automated `pytest` test suite and GitHub Actions CI workflow
- **Performance & UX**:
  - Multithreaded operations (thread pool)
  - Progress bars via `tqdm`
  - Colored terminal output and structured logging

## Project Structure

```text
run.py                        # Entry point (CLI with --demo & --no-sarif flags)
reconforge/
  main.py                     # Orchestrates full recon pipeline

core/
  config.py                   # Global configuration, tool paths, directory layout
  logger.py                   # Logging utilities + color support
  thread_manager.py           # Thread pool helper with progress bars

modules/
  subdomain_enum.py           # subfinder / amass / assetfinder aggregation
  dns_intelligence.py         # DNS records + suspicious findings
  live_host_detection.py      # httpx live host probing
  screenshot_capture.py       # gowitness screenshots
  port_scanner.py             # nmap JSON scans
  vulnerability_scan.py       # nuclei orchestrator
  directory_discovery.py      # ffuf directory fuzzing
  tech_stack_detector.py      # Wappalyzer-style tech detection
  subdomain_takeover_check.py # CNAME-based takeover checks
  api_endpoint_finder.py      # JS parsing for `/api` endpoints
  darkweb_breach_check.py     # Pluggable breach check stub

ai_engine/
  risk_scoring.py             # Heuristic risk scores per host
  false_positive_filter.py    # Noise reduction on findings
  attack_surface_analysis.py  # Top critical assets

reporting/
  html_report.py              # Professional HTML report
  json_export.py              # JSON export
  sarif_export.py             # SARIF 2.1.0 export for GitHub Code Scanning
  dashboard_generator.py      # HTML+Chart.js dashboard

tests/
  test_reconforge.py          # Pytest suite (sanitization, risk scoring, SARIF, demo E2E)

Dockerfile                    # Containerized CLI runtime

results/
  logs/                       # Runtime logs
  <target>/                   # Per-target results (reports, JSON, screenshots)
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/bhanuteja05/ReconForge.git
cd ReconForge
```

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv
source venv/bin/activate  # Windows: venv\\Scripts\\activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

## External Security Tools

ReconForge assumes the following tools are installed and available in your `PATH`:

- **Subdomain enumeration**
  - `subfinder`
  - `amass`
  - `assetfinder`
- **Live host detection**
  - `httpx`
- **Screenshot capture**
  - `gowitness`
- **Port scanning**
  - `nmap`
- **Vulnerability scanning**
  - `nuclei`
- **Directory discovery**
  - `ffuf`

You can install them via your OS package manager or from their respective repositories:

- Subfinder: `https://github.com/projectdiscovery/subfinder`
- Amass: `https://github.com/owasp-amass/amass`
- Assetfinder: `https://github.com/tomnomnom/assetfinder`
- Httpx: `https://github.com/projectdiscovery/httpx`
- Gowitness: `https://github.com/sensepost/gowitness`
- Nmap: `https://nmap.org/`
- Nuclei: `https://github.com/projectdiscovery/nuclei`
- Ffuf: `https://github.com/ffuf/ffuf`

> Note: On Windows, you may need to install some of these tools via WSL or use precompiled binaries.

## Usage

Offline deterministic demo (safe for verification and CI):

```bash
python run.py demo.example.com --demo
```

Full live reconnaissance run (authorized targets only):

```bash
python run.py example.com
```

Run automated tests:

```bash
pytest -v
```

During execution, the tool will log progress such as:

```text
[INFO] Starting reconnaissance
[INFO] Enumerating subdomains
[INFO] Detecting live hosts
[INFO] Running vulnerability scan
[INFO] Generating security report
```

### Outputs

For a target `example.com`, results are written to:

- `results/example.com/reconforge_report.html` – **HTML report**
- `results/example.com/reconforge_results.json` – **Raw JSON export**
- `results/example.com/reconforge_results.sarif` – **SARIF 2.1.0 report**
- `results/example.com/reconforge_dashboard.html` – **Visual dashboard**
- `results/logs/example.com.log` – **Runtime log file**

Screenshots (if `gowitness` is installed) are placed under:

- `results/example.com/screenshots/`

## Security & Safety Notes

- **Input sanitization**: Domains are normalized and sanitized before use in commands.
- **Subprocess safety**: All external commands are invoked via lists (no shell injection) with configurable timeouts.
- **Logging**: Logs are written both to console and to `results/logs/` for later review.
- **False-positive handling**: Vulnerabilities are passed through a conservative heuristic filter; always verify before reporting.

## Extending ReconForge

- Add new recon modules under `modules/` and wire them into `reconforge/main.py`.
- Enhance the AI layer (`ai_engine/`) with ML-based models for risk scoring or clustering.
- Customize HTML/JS in `reporting/` for your team’s branding or additional visualizations.
- Integrate with ticketing systems or chat platforms by consuming the JSON export.

## Disclaimer

ReconForge is intended for **authorized security testing only**.  
Always ensure you have explicit permission to test any target.  
The authors and contributors are not responsible for misuse or any damage caused.

