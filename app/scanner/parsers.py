"""
Parsers for converting scanner outputs into normalized structures.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List


def parse_amass_lines(lines: Iterable[str]) -> List[str]:
    """
    Amass typically outputs one hostname per line; ignore empty lines/comments.
    """
    subdomains: List[str] = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        subdomains.append(text)
    return subdomains


def parse_httpx_lines(lines: Iterable[str]) -> List[str]:
    """
    httpx -json outputs JSONL; this helper extracts URLs only.
    """
    urls: List[str] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            rec = json.loads(text)
        except json.JSONDecodeError:
            continue
        url = rec.get("url")
        if isinstance(url, str) and url:
            urls.append(url)
    return urls


def parse_httpx_json_lines(lines: Iterable[str]) -> List[Dict[str, Any]]:
    """
    Parse httpx JSONL lines into a list of metadata dicts.

    Expected fields (if present):
      - url
      - status_code
      - title
      - webserver
      - technologies
    """
    items: List[Dict[str, Any]] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            rec = json.loads(text)
        except json.JSONDecodeError:
            continue
        item: Dict[str, Any] = {
            "url": rec.get("url"),
            "status_code": rec.get("status_code"),
            "title": rec.get("title"),
            "webserver": rec.get("webserver"),
            "technologies": rec.get("technologies") or rec.get("tech", []),
        }
        items.append(item)
    return items


def parse_nmap_output(raw: str) -> List[Dict[str, Any]]:
    """
    Very lightweight parser for nmap's normal text output to extract open ports.
    """
    open_ports: List[Dict[str, Any]] = []
    current_host: str | None = None

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Nmap scan report for "):
            # Example: "Nmap scan report for example.com (93.184.216.34)"
            remainder = stripped[len("Nmap scan report for ") :]
            current_host = remainder.split(" ")[0]
        elif (
            current_host
            and "/" in stripped
            and ("open" in stripped)
            and not stripped.startswith("PORT")
        ):
            # Example: "443/tcp open  https"
            parts = stripped.split()
            try:
                port_proto = parts[0]
                state = parts[1]
                service = parts[2] if len(parts) > 2 else ""
            except IndexError:
                continue

            if "open" not in state:
                continue

            try:
                port_str, proto = port_proto.split("/", 1)
                port = int(port_str)
            except ValueError:
                continue

            open_ports.append(
                {
                    "host": current_host,
                    "port": port,
                    "proto": proto,
                    "service": service,
                }
            )

    return open_ports


def parse_nuclei_jsonl(raw: str) -> List[Dict[str, Any]]:
    """
    Parse nuclei JSONL output into a list of vulnerability dicts.
    """
    vulns: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            rec = json.loads(text)
        except json.JSONDecodeError:
            continue

        vulns.append(
            {
                "tool": "nuclei",
                "severity": str(rec.get("severity", "")).lower(),
                "name": rec.get("template-id") or rec.get("info", {}).get("name"),
                "matched": rec.get("matched-at") or rec.get("host"),
                "tags": rec.get("info", {}).get("tags", []),
                "host": rec.get("host"),
                "url": rec.get("matched-at") or rec.get("url"),
            }
        )
    return vulns


def parse_zap_output(raw: str) -> List[Dict[str, Any]]:
    """
    Basic parsing of ZAP baseline output.

    If we cannot reliably structure findings, fall back to a single
    "Info" record containing the raw output.
    """
    findings: List[Dict[str, Any]] = []
    text = raw.strip()
    if not text:
        return findings

    findings.append(
        {
            "risk": "Info",
            "name": "ZAP baseline output",
            "url": "",
            "param": "",
            "evidence": text[:4000],
        }
    )
    return findings


