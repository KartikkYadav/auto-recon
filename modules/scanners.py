import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .utils import run_command, which


def _base_target(target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        return urlparse(target).hostname or target
    return target.split("/")[0]


def _base_url(target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        return target.rstrip("/")
    return f"http://{target.rstrip('/')}"


def check_tools(tools: list[str]) -> dict[str, bool]:
    return {t: which(t) is not None for t in tools}


def run_nmap(target: str, out_dir: Path, timeout: int = 600, ports: str | None = None, top_ports: int | None = 100) -> dict:
    host = _base_target(target)
    out_prefix = out_dir / f"nmap_{host.replace('.', '_')}"
    cmd = ["nmap", "-sV", "-sC", "-T4", "-Pn", "--version-light", "--max-retries", "1"]
    if ports:
        cmd += ["-p", str(ports)]
    elif top_ports:
        cmd += ["--top-ports", str(top_ports)]
    cmd += [
        "--host-timeout", f"{max(60, timeout - 5)}s",
        "-oN", str(out_prefix) + ".txt",
        "-oX", str(out_prefix) + ".xml",
        host,
    ]
    res = run_command(cmd, timeout=timeout)
    findings = parse_nmap_findings(res["stdout"])
    res["findings"] = findings
    res["tool"] = "nmap"
    res["target"] = host
    return res


def parse_nmap_findings(output: str) -> list[dict]:
    findings = []
    for line in output.splitlines():
        # e.g. 80/tcp open  http    Apache httpd 2.4.49
        m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", line.strip())
        if m:
            port, proto, service, version = m.groups()
            findings.append({
                "title": f"Open port {port}/{proto} ({service})",
                "severity": "info",
                "description": f"Service: {service} {version}".strip(),
                "evidence": line.strip(),
                "port": int(port),
                "service": service,
                "version": version.strip(),
            })
    # flag common risky services
    risky = {"telnet": "high", "ftp": "medium", "smb": "medium", "msrpc": "medium", "rdp": "medium", "vnc": "high"}
    for f in findings:
        svc = f["service"].lower()
        for key, sev in risky.items():
            if key in svc:
                f["severity"] = sev
                f["title"] = f"Potentially risky exposed service: {f['service']} on {f['port']}/{ 'tcp'}"
                break
    return findings


def run_whatweb(target: str, timeout: int = 120) -> dict:
    url = _base_url(target)
    cmd = ["whatweb", "--color=never", "-a", "3", url]
    res = run_command(cmd, timeout=timeout)
    res["findings"] = parse_whatweb_findings(res["stdout"], url)
    res["tool"] = "whatweb"
    res["target"] = url
    return res


def parse_whatweb_findings(output: str, url: str) -> list[dict]:
    findings = []
    text = output.strip()
    if not text:
        return findings
    findings.append({
        "title": "Web technologies fingerprinted",
        "severity": "info",
        "description": "WhatWeb identified the following technologies.",
        "evidence": text[:2000],
    })
    # naive checks for interesting headers/tech
    lowered = text.lower()
    if "php/" in lowered:
        findings.append({
            "title": "PHP version disclosed",
            "severity": "low",
            "description": "The server discloses its PHP version, which may aid attackers.",
            "evidence": text[:1000],
        })
    if "apache/" in lowered or "nginx/" in lowered:
        findings.append({
            "title": "Web server version disclosed",
            "severity": "low",
            "description": "The server discloses its web server version.",
            "evidence": text[:1000],
        })
    return findings


def run_nikto(target: str, timeout: int = 600) -> dict:
    url = _base_url(target)
    cmd = ["nikto", "-host", url, "-nointeractive", "-ask", "no"]
    res = run_command(cmd, timeout=timeout)
    res["findings"] = parse_nikto_findings(res["stdout"])
    res["tool"] = "nikto"
    res["target"] = url
    return res


def parse_nikto_findings(output: str) -> list[dict]:
    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("+"):
            continue
        # skip meta lines
        if any(x in line.lower() for x in ["target ip:", "target hostname:", "target port:", "start time:", "end time:", "requests:", "host(s) tested"]):
            continue
        severity = "medium"
        low_markers = ["x-powered-by", "etag", "cookie", "banner", "x-frame-options", "x-content-type-options", "missing"]
        high_markers = ["vuln", "rce", "sql injection", "xss", "backdoor", "default password", "admin login", "remote"]
        lowered = line.lower()
        if any(m in lowered for m in high_markers):
            severity = "high"
        elif any(m in lowered for m in low_markers):
            severity = "low"
        # OSVDB/CVE extraction
        cves = re.findall(r"(CVE-\d{4}-\d+)", line, re.IGNORECASE)
        title = line.lstrip("+ ").strip()
        if len(title) > 120:
            title = title[:117] + "..."
        findings.append({
            "title": title or "Nikto finding",
            "severity": severity,
            "description": line.lstrip("+ ").strip(),
            "evidence": line,
            "cves": cves,
        })
    return findings


def run_dirsearch(target: str, out_dir: Path, timeout: int = 600) -> dict:
    url = _base_url(target)
    json_out = out_dir / "dirsearch.json"
    cmd = [
        "dirsearch", "-u", url,
        "-e", "php,asp,aspx,js,txt,html,bak,zip",
        "--format", "json", "-o", str(json_out),
        "--timeout", "10", "--retries", "1", "-q",
    ]
    res = run_command(cmd, timeout=timeout)
    findings = []
    if json_out.exists():
        try:
            data = json.loads(json_out.read_text(errors="ignore") or "{}")
            findings = parse_dirsearch_findings(data, url)
        except Exception:
            findings = parse_dirsearch_stdout(res["stdout"], url)
    else:
        findings = parse_dirsearch_stdout(res["stdout"], url)
    res["findings"] = findings
    res["tool"] = "dirsearch"
    res["target"] = url
    res["output_file"] = str(json_out)
    return res


def parse_dirsearch_findings(data: dict, base_url: str) -> list[dict]:
    findings = []
    results = data.get("results", []) if isinstance(data, dict) else []
    for item in results:
        if not isinstance(item, dict):
            continue
        status = item.get("status")
        path = item.get("url") or item.get("path") or ""
        length = item.get("content-length") or item.get("contentLength")
        redirect = item.get("redirect")
        sev = "info"
        if status in (200, 204):
            sev = "low"
        if any(x in str(path).lower() for x in ["admin", "backup", ".git", "config", ".env", "db", "shell"]):
            sev = "medium"
        desc = f"Discovered path (status {status}, length {length})."
        if redirect:
            desc += f" Redirect: {redirect}"
        findings.append({
            "title": f"Discovered path: {path}",
            "severity": sev,
            "description": desc,
            "evidence": json.dumps(item, ensure_ascii=False)[:1000],
            "status": status,
            "path": path,
        })
    return findings


def parse_dirsearch_stdout(output: str, base_url: str) -> list[dict]:
    findings = []
    for line in output.splitlines():
        m = re.search(r"(\d{3})\s+\S+\s+(https?://\S+)", line)
        if m:
            status = int(m.group(1))
            url = m.group(2)
            findings.append({
                "title": f"Discovered path: {url}",
                "severity": "low" if status == 200 else "info",
                "description": f"Discovered path (status {status}).",
                "evidence": line.strip(),
                "status": status,
                "path": url,
            })
    return findings


def run_nuclei(target: str, out_dir: Path, timeout: int = 900) -> dict:
    url = _base_url(target)
    jsonl_out = out_dir / "nuclei.jsonl"
    cmd = [
        "nuclei", "-u", url,
        "-jsonl", "-o", str(jsonl_out),
        "-silent", "-severity", "critical,high,medium,low,info",
    ]
    res = run_command(cmd, timeout=timeout)
    findings = []
    if jsonl_out.exists():
        for line in jsonl_out.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            findings.append(parse_nuclei_item(obj))
    # fallback: try parse stdout as json lines
    if not findings and res["stdout"].strip():
        for line in res["stdout"].splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                findings.append(parse_nuclei_item(obj))
            except Exception:
                pass
    res["findings"] = findings
    res["tool"] = "nuclei"
    res["target"] = url
    res["output_file"] = str(jsonl_out)
    return res


def parse_nuclei_item(obj: dict) -> dict:
    info = obj.get("info", {}) if isinstance(obj, dict) else {}
    severity = (info.get("severity") or "info").lower()
    name = info.get("name") or obj.get("template-id") or "Nuclei finding"
    desc = info.get("description") or ""
    matched = obj.get("matched-at") or obj.get("host") or ""
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    return {
        "title": name,
        "severity": severity,
        "description": desc or f"Template {obj.get('template-id','')} matched.",
        "evidence": str(matched)[:1000],
        "matched_at": matched,
        "template_id": obj.get("template-id"),
        "references": refs,
        "tags": tags,
        "cves": [t for t in tags if str(t).lower().startswith("cve")],
    }
