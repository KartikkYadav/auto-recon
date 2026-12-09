import shutil
import subprocess
from datetime import datetime
from pathlib import Path


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def ensure_dir(path: str | Path) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in value).strip("_")


def run_command(cmd: list[str], timeout: int = 300) -> dict:
    """Run a command and return structured result."""
    started = datetime.now()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "cmd": cmd,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "timed_out": False,
            "duration_sec": (datetime.now() - started).total_seconds(),
        }
    except FileNotFoundError:
        return {
            "cmd": cmd,
            "returncode": 127,
            "stdout": "",
            "stderr": f"Command not found: {cmd[0]}",
            "timed_out": False,
            "duration_sec": (datetime.now() - started).total_seconds(),
        }
    except subprocess.TimeoutExpired as e:
        return {
            "cmd": cmd,
            "returncode": -1,
            "stdout": e.stdout or "",
            "stderr": (e.stderr or "") + f"\n[timeout] Command exceeded {timeout}s",
            "timed_out": True,
            "duration_sec": (datetime.now() - started).total_seconds(),
        }
