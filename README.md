# ReconForge - Advanced Bug Bounty Reconnaissance & Vulnerability Intelligence Framework

ReconForge is a Python-based, modular reconnaissance and vulnerability intelligence framework designed for penetration testers and bug bounty hunters. It orchestrates common recon tools, adds a lightweight AI analysis layer, and generates professional-grade reports.

> Example usage:
>
> ```bash
> python reconforge.py example.com
> ```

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
  - Professional HTML security report
  - JSON export for automation
  - Visual attack-surface dashboard (Chart.js)
- **Performance & UX**:
  - Multithreaded operations (thread pool)
  - Progress bars via `tqdm`
  - Colored terminal output and structured logging

## Project Structure

```text
reconforge.py                 # Entry point (CLI)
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
  dashboard_generator.py      # HTML+Chart.js dashboard

results/
  logs/                       # Runtime logs
  <target>/                   # Per-target results (reports, JSON, screenshots)
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-org/reconforge.git
cd reconforge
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

Basic run:

```bash
python reconforge.py example.com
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

