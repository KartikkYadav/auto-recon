# Automated Reconnaissance & Network Scanning Tool

A Python-based CLI tool that automates network scanning and web reconnaissance by orchestrating **Nmap**, **WhatWeb**, **Nikto**, **Dirsearch**, and **Nuclei**. It aggregates findings, normalizes them by severity, and generates a professional **PDF report** for streamlined analysis.

## Features

- **Automated recon workflow**: run multiple industry-standard tools from a single command
- **Modular scanner design**: each tool is wrapped in its own runner/parser for easy extension
- **Severity-based reporting**: findings categorized as `Critical / High / Medium / Low / Info`
- **PDF report generation**: executive summary, tool execution status, and per-tool findings with evidence
- **JSON export (optional)**: raw structured results for further processing
- **Graceful handling**: skips missing tools (optional), captures timeouts/errors, and continues the run

## Tools Integrated

| Tool | Purpose |
|---|---|
| [Nmap](https://nmap.org/) | Port/service discovery and version detection |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | Web technology fingerprinting |
| [Nikto](https://github.com/sullo/nikto) | Web server misconfiguration/vulnerability checks |
| [Dirsearch](https://github.com/maurosoria/dirsearch) | Web content/directory brute-forcing |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability scanning |

## Project Structure

```text
auto-recon/
├── auto_recon.py          # CLI entry point
├── modules/
│   ├── __init__.py
│   ├── scanners.py        # Tool runners and output parsers
│   ├── report.py          # PDF report generator (ReportLab)
│   └── utils.py           # Helpers (command exec, paths, etc.)
├── reports/               # Generated reports (gitignored)
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Requirements

### System tools
Install the external tools you want to use and make sure they are in your `PATH`:

```bash
# Debian/Kali
sudo apt update
sudo apt install -y nmap nikto whatweb dirsearch nuclei

# or install nuclei via ProjectDiscovery release if needed
```

> You can run with `--skip-missing` to skip any tool that isn't installed.

### Installation

```bash
git clone https://github.com/KartikkYadav/auto-recon.git
cd auto-recon
```

### Python dependencies

```bash
python3 -m pip install -r requirements.txt
```


## Usage

Basic scan:

```bash
python3 auto_recon.py 10.10.10.10
```

Scan a URL and save a custom report name:

```bash
python3 auto_recon.py https://example.com -o reports/example_report.pdf
```

Run only selected tools:

```bash
python3 auto_recon.py 10.10.10.10 --tools nmap,whatweb,nuclei
```

Skip missing tools and also export JSON:

```bash
python3 auto_recon.py example.com --skip-missing --json
```

### CLI Options

```text
usage: auto_recon.py [-h] [-o OUTPUT] [--tools TOOLS] [--timeout TIMEOUT]
                     [--skip-missing] [--json] [-q]
                     target

positional arguments:
  target                Target IP, hostname, or URL

options:
  -h, --help            show this help message and exit
  -o, --output OUTPUT   Output PDF path (default: reports/<target>_<ts>/report.pdf)
  --tools TOOLS         Comma-separated tools to run (default: nmap,whatweb,nikto,dirsearch,nuclei)
  --timeout TIMEOUT     Default per-tool timeout in seconds (default: 600)
  --skip-missing        Skip tools that are not installed instead of failing
  --json                Also write raw results JSON alongside the PDF
  -q, --quiet           Reduce console output
```

## Sample Output

The generated PDF report includes:
- **Executive summary** with severity counts
- **Tool execution status** (command status, duration, parsed findings count)
- **Per-tool findings** grouped by severity with evidence/details
- **Raw output snippets** when parsing yields no structured findings

Reports are saved to:

```text
reports/<target>_<timestamp>/report.pdf
```

## How It Works

1. Validates the selected tools and target
2. Runs each scanner with safe subprocess execution and timeouts
3. Parses tool output into normalized finding objects (`title`, `severity`, `description`, `evidence`)
4. Builds a severity-sorted PDF report using ReportLab
5. Optionally exports the full raw result set as JSON

## Extending

To add a new scanner:
1. Add a runner/parser function in `modules/scanners.py`
2. Register it in `TOOL_RUNNERS` in `auto_recon.py`
3. (Optional) tune severity mapping in the parser

## Legal Disclaimer

This tool is intended for **authorized security testing and educational purposes only**. Do not scan systems without explicit permission. The author is not responsible for misuse or damage caused by this tool.

## License

MIT License - see [LICENSE](LICENSE).
