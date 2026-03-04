"""
Scanner tool integration helpers (amass, httpx, nmap, nuclei, zap baseline).

All tools are invoked via subprocess with:
- explicit argument lists (no shell=True)
- conservative timeouts
- stdout/stderr capture
- max output size guards
"""

from __future__ import annotations

import shutil
import subprocess
from typing import Dict, Iterable, List, Optional

import dns.resolver


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def get_tool_path(name: str) -> Optional[str]:
    return shutil.which(name)


def get_tool_version(
    name: str,
    version_args: Optional[List[str]] = None,
    timeout: int = 10,
) -> Optional[str]:
    """
    Attempt to obtain a tool's version string using a small, bounded command.
    """
    path = shutil.which(name)
    if not path:
        return None

    args = version_args or ["-version"]
    result = run_cmd([path] + args, timeout=timeout, max_bytes=2048)
    raw = result["stdout"] or result["stderr"]
    if not raw:
        return None
    text = raw.decode(errors="ignore").strip()
    if not text:
        return None
    return text.splitlines()[0]


def run_cmd(
    cmd: List[str],
    timeout: int,
    max_bytes: int = 2_000_000,
    stdin_data: Optional[bytes] = None,
) -> Dict[str, object]:
    """
    Run a command safely with timeout and output size limits.
    """
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        return {
            "stdout": b"",
            "stderr": b"",
            "rc": 127,
            "timeout": False,
        }

    try:
        stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        timed_out = True

    # Enforce max_bytes by truncation.
    if len(stdout) > max_bytes:
        stdout = stdout[:max_bytes]
    if len(stderr) > max_bytes:
        stderr = stderr[:max_bytes]

    return {
        "stdout": stdout,
        "stderr": stderr,
        "rc": proc.returncode,
        "timeout": timed_out,
    }


def run_amass_enum(domain: str, timeout: int = 60) -> Dict[str, object]:
    """
    Run amass in passive enum mode for a single domain.
    """
    if not tool_exists("amass"):
        return {"skipped": True, "reason": "amass not installed", "lines": []}

    result = run_cmd(
        ["amass", "enum", "-passive", "-d", domain, "-timeout", "5"],
        timeout=timeout,
    )
    lines = result["stdout"].decode(errors="ignore").splitlines()
    return {**result, "skipped": False, "reason": None, "lines": lines}


def run_httpx(hosts: Iterable[str], timeout: int = 60) -> Dict[str, object]:
    """
    Run httpx over a list of hostnames, returning JSONL metadata lines.
    """
    if not tool_exists("httpx"):
        return {"skipped": True, "reason": "httpx not installed", "lines": []}

    hosts_text = "\n".join(sorted(set(h.strip() for h in hosts if h.strip())))
    if not hosts_text:
        return {"skipped": False, "reason": "no hosts provided", "lines": []}

    result = run_cmd(
        [
            "httpx",
            "-silent",
            "-status-code",
            "-title",
            "-server",
            "-tech-detect",
            "-json",
        ],
        timeout=timeout,
        stdin_data=hosts_text.encode(),
    )
    lines = result["stdout"].decode(errors="ignore").splitlines()
    return {**result, "skipped": False, "reason": None, "lines": lines}


def run_nmap(hosts: Iterable[str], timeout: int = 120) -> Dict[str, object]:
    """
    Run a light nmap scan for open ports/services.
    """
    if not tool_exists("nmap"):
        return {"skipped": True, "reason": "nmap not installed", "output": ""}

    host_list = sorted(set(h.strip() for h in hosts if h.strip()))
    if not host_list:
        return {"skipped": False, "reason": "no hosts provided", "output": ""}

    cmd = [
        "nmap",
        "-T3",
        "-F",
        "--top-ports",
        "100",
        "-sV",
        "--version-light",
        "--open",
        *host_list,
    ]
    result = run_cmd(cmd, timeout=timeout)
    output = result["stdout"].decode(errors="ignore")
    return {**result, "skipped": False, "reason": None, "output": output}


def run_nuclei(urls: Iterable[str], timeout: int = 300) -> Dict[str, object]:
    """
    Run nuclei over a list of URLs in JSONL mode with a conservative rate limit.
    """
    if not tool_exists("nuclei"):
        return {"skipped": True, "reason": "nuclei not installed", "jsonl": ""}

    url_list = sorted(set(u.strip() for u in urls if u.strip()))
    if not url_list:
        return {"skipped": False, "reason": "no urls provided", "jsonl": ""}

    urls_text = "\n".join(url_list)
    cmd = [
        "nuclei",
        "-silent",
        "-jsonl",
        "-severity",
        "critical,high,medium,low,info",
        "-rate-limit",
        "10",
    ]
    result = run_cmd(cmd, timeout=timeout, stdin_data=urls_text.encode())
    jsonl = result["stdout"].decode(errors="ignore")
    return {**result, "skipped": False, "reason": None, "jsonl": jsonl}


def run_zap_baseline(url: str, timeout: int = 600) -> Dict[str, object]:
    """
    Run OWASP ZAP baseline scan if available.

    Prefer zap-baseline.py if present. If not installed, mark as skipped.
    """
    zap_baseline = shutil.which("zap-baseline.py") or shutil.which("zap-baseline")
    if not zap_baseline:
        return {"skipped": True, "reason": "zap baseline not installed", "output": ""}

    cmd = [
        zap_baseline,
        "-t",
        url,
        "-m",
        "10",
        "-I",
    ]
    result = run_cmd(cmd, timeout=timeout)
    output = result["stdout"].decode(errors="ignore")
    return {**result, "skipped": False, "reason": None, "output": output}


def _get_txt_records(name: str) -> List[str]:
    records: List[str] = []
    try:
        answers = dns.resolver.resolve(name, "TXT")  # type: ignore[attr-defined]
    except Exception:
        return records
    for rdata in answers:
        try:
            txt = "".join([part.decode() if isinstance(part, bytes) else str(part) for part in rdata.strings])  # type: ignore[attr-defined]
        except Exception:
            txt = str(rdata)
        records.append(txt)
    return records


def check_email_security(domain: str, dkim_selector: Optional[str] = None) -> Dict[str, object]:
    """
    Check SPF, DMARC and optionally DKIM records for a domain.
    """
    result: Dict[str, object] = {
        "domain": domain,
        "spf_present": False,
        "dmarc_present": False,
        "dkim_present": None,
        "dkim_checked": False,
    }

    spf_records = _get_txt_records(domain)
    if any(r.lower().startswith("v=spf1") for r in spf_records):
        result["spf_present"] = True

    dmarc_name = f"_dmarc.{domain}"
    dmarc_records = _get_txt_records(dmarc_name)
    if any(r.lower().startswith("v=dmarc1") for r in dmarc_records):
        result["dmarc_present"] = True

    if dkim_selector:
        dkim_name = f"{dkim_selector}._domainkey.{domain}"
        dkim_records = _get_txt_records(dkim_name)
        result["dkim_checked"] = True
        result["dkim_present"] = bool(dkim_records)

    return result
