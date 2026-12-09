#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path

from modules.scanners import check_tools, run_dirsearch, run_nikto, run_nmap, run_nuclei, run_whatweb
from modules.report import generate_pdf_report
from modules.utils import ensure_dir, safe_name, timestamp


TOOL_RUNNERS = {
    "nmap": run_nmap,
    "whatweb": run_whatweb,
    "nikto": run_nikto,
    "dirsearch": run_dirsearch,
    "nuclei": run_nuclei,
}

DEFAULT_TOOLS = ["nmap", "whatweb", "nikto", "dirsearch", "nuclei"]


def parse_args():
    p = argparse.ArgumentParser(
        description="Automated Reconnaissance & Network Scanning Tool",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("target", help="Target IP, hostname, or URL (e.g. 10.10.10.10 or https://example.com)")
    p.add_argument("-o", "--output", help="Output PDF path. Default: reports/<target>_<ts>/report.pdf")
    p.add_argument("--tools", default=",".join(DEFAULT_TOOLS),
                   help="Comma-separated tools to run (nmap,whatweb,nikto,dirsearch,nuclei)")
    p.add_argument("--timeout", type=int, default=600, help="Default per-tool timeout in seconds (nuclei uses max of this and 900)")
    p.add_argument("--nmap-ports", help="Nmap ports to scan (e.g. 80,443 or 1-1000). Overrides --nmap-top-ports")
    p.add_argument("--nmap-top-ports", type=int, default=100, help="Scan Nmap top N ports (faster than default 1000)")
    p.add_argument("--skip-missing", action="store_true", help="Skip tools that are not installed instead of failing")
    p.add_argument("--json", action="store_true", help="Also write raw results JSON alongside the PDF")
    p.add_argument("-q", "--quiet", action="store_true", help="Reduce console output")
    return p.parse_args()


def log(msg: str, quiet: bool = False):
    if not quiet:
        print(msg)


def main():
    args = parse_args()
    target = args.target.strip()
    selected = [t.strip().lower() for t in args.tools.split(",") if t.strip()]
    invalid = [t for t in selected if t not in TOOL_RUNNERS]
    if invalid:
        print(f"[!] Unknown tool(s): {', '.join(invalid)}. Valid: {', '.join(DEFAULT_TOOLS)}", file=sys.stderr)
        return 2

    availability = check_tools(selected)
    missing = [t for t, ok in availability.items() if not ok]
    if missing and not args.skip_missing:
        print(f"[!] Missing required tool(s): {', '.join(missing)}", file=sys.stderr)
        print("    Install them or re-run with --skip-missing.", file=sys.stderr)
        return 2

    ts = timestamp()
    run_dir = ensure_dir(Path("reports") / f"{safe_name(target)}_{ts}")
    pdf_path = Path(args.output) if args.output else run_dir / "report.pdf"

    log(f"[*] Target: {target}", args.quiet)
    log(f"[*] Output dir: {run_dir}", args.quiet)
    log(f"[*] Tools: {', '.join(selected)}", args.quiet)

    results = []
    for tool in selected:
        if not availability.get(tool, False):
            log(f"[-] Skipping {tool} (not installed)", args.quiet)
            results.append({
                "tool": tool,
                "target": target,
                "cmd": [],
                "returncode": 127,
                "stdout": "",
                "stderr": f"{tool} not found in PATH",
                "findings": [],
                "skipped": True,
                "skip_reason": "not installed",
                "duration_sec": 0.0,
            })
            continue

        log(f"[*] Running {tool}...", args.quiet)
        try:
            if tool == "nmap":
                res = TOOL_RUNNERS[tool](target, run_dir, timeout=args.timeout, ports=args.nmap_ports, top_ports=args.nmap_top_ports)
            elif tool == "dirsearch":
                res = TOOL_RUNNERS[tool](target, run_dir, timeout=args.timeout)
            elif tool == "nuclei":
                res = TOOL_RUNNERS[tool](target, run_dir, timeout=max(args.timeout, 900))
            elif tool == "nikto":
                res = TOOL_RUNNERS[tool](target, timeout=max(args.timeout, 600))
            elif tool == "whatweb":
                res = TOOL_RUNNERS[tool](target, timeout=min(args.timeout, 180))
            else:
                res = TOOL_RUNNERS[tool](target)
        except Exception as e:
            res = {
                "tool": tool,
                "target": target,
                "cmd": [tool],
                "returncode": 1,
                "stdout": "",
                "stderr": f"Unhandled error: {e}",
                "findings": [],
                "timed_out": False,
                "duration_sec": 0.0,
            }
        findings_count = len(res.get("findings", []))
        status = "ok" if res.get("returncode", 1) == 0 else "error"
        if res.get("timed_out"):
            status = "timeout"
        log(f"    [{status}] {tool}: {findings_count} finding(s) parsed", args.quiet)
        results.append(res)

    meta = {
        "tools_requested": selected,
        "tools_available": availability,
        "target": target,
    }

    report_path = generate_pdf_report(target, results, pdf_path, meta=meta)
    log(f"[+] PDF report saved: {report_path}", args.quiet)

    if args.json:
        json_path = report_path.with_suffix(".json")
        payload = {"target": target, "meta": meta, "results": results}
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        log(f"[+] JSON results saved: {json_path}", args.quiet)

    # exit non-zero only if everything failed/skipped
    ran = [r for r in results if not r.get("skipped")]
    if ran and all(r.get("returncode", 1) != 0 for r in ran):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
