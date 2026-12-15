#!/usr/bin/env python3
"""Build the embedded knowledge pack from the official sources.

The output is committed so the agent binary does not need network access at
runtime. Re-run this script to refresh the pack; it writes the packs to
crates/apex-knowledge/data/ (where the binary embeds them) and records the
source URL, license, retrieval date and source digest in
knowledge/data/sources.json.

Usage:
    python3 scripts/knowledge/build.py
    python3 scripts/knowledge/build.py --sources capec
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "knowledge" / "data"
# The Rust crates embed these files with include_str!/include_bytes!, so the
# packs must land here for a rebuild to reach the binary.
PACK_DIR = ROOT / "crates" / "apex-knowledge" / "data"
LICENSES = ROOT / "knowledge" / "licenses"

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_LICENSE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
WSTG_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/checklists/checklist.json"
WSTG_LICENSE_URL = "https://raw.githubusercontent.com/OWASP/wstg/master/LICENSE"
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv"
CWE_TERMS_URL = "https://cwe.mitre.org/about/termsofuse.html"
CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
CAPEC_TERMS_URL = "https://capec.mitre.org/about/termsofuse.html"

MAX_ATTACK_DESCRIPTION = 400
MAX_WSTG_DESCRIPTION = 400
MAX_CWE_DESCRIPTION = 300
MAX_CAPEC_DESCRIPTION = 300

CWE_TERMS_TEXT = """CWE™ is free to use by any organization or individual for any research,
development, and/or commercial purposes, per these CWE Terms of Use.
Accordingly, The MITRE Corporation hereby grants you a non-exclusive,
royalty-free license to use CWE for research, development, and commercial
purposes. Any copy you make for such purposes is authorized on the condition
that you reproduce MITRE's copyright designation and this license in any such
copy. CWE is a trademark of The MITRE Corporation.

Copyright © 2006-2026, The MITRE Corporation.

Full terms: https://cwe.mitre.org/about/termsofuse.html
"""

CAPEC_TERMS_TEXT = """The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
royalty-free license to use Common Attack Pattern Enumeration and
Classification (CAPEC™) for research, development, and commercial purposes.
Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy. CAPEC and
the CAPEC logo are trademarks of The MITRE Corporation.

Copyright © 2007-2026, The MITRE Corporation.

Full terms: https://capec.mitre.org/about/termsofuse.html
"""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "apex-knowledge-build/1"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def clip(text: str, limit: int) -> tuple[str, bool]:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text, False
    return text[: limit - 1].rstrip() + "…", True


def attack_entries(raw: bytes) -> list[dict]:
    bundle = json.loads(raw)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref or not ref.get("external_id"):
            continue
        description, truncated = clip(obj.get("description", ""), MAX_ATTACK_DESCRIPTION)
        tactics = sorted(
            {
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
            }
        )
        out.append(
            {
                "id": ref["external_id"],
                "name": obj.get("name", ""),
                "category": tactics,
                "description": description,
                "truncated": truncated,
                "url": ref.get("url") or f"https://attack.mitre.org/techniques/{ref['external_id'].replace('.', '/')}/",
            }
        )
    return sorted(out, key=lambda e: e["id"])


def wstg_entries(raw: bytes) -> list[dict]:
    checklist = json.loads(raw)
    out: list[dict] = []
    for category, body in checklist.get("categories", {}).items():
        for test in body.get("tests", []):
            description, truncated = clip(" ".join(test.get("objectives", [])), MAX_WSTG_DESCRIPTION)
            out.append(
                {
                    "id": test.get("id", ""),
                    "name": test.get("name", ""),
                    "category": [category],
                    "description": description,
                    "truncated": truncated,
                    "url": test.get("reference", ""),
                }
            )
    return sorted(out, key=lambda e: e["id"])


def cwe_entries(raw_zip: bytes) -> list[dict]:
    out: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
        if not name:
            raise SystemExit("CWE archive has no CSV")
        text = io.TextIOWrapper(zf.open(name), encoding="utf-8", errors="replace", newline="")
        for row in csv.DictReader(text):
            cid = (row.get("CWE-ID") or "").strip()
            if not cid.isdigit():
                continue
            description, truncated = clip(row.get("Description", ""), MAX_CWE_DESCRIPTION)
            out.append(
                {
                    "id": f"CWE-{cid}",
                    "name": (row.get("Name") or "").strip(),
                    "category": [(row.get("Weakness Abstraction") or "").strip()],
                    "status": (row.get("Status") or "").strip(),
                    "description": description,
                    "truncated": truncated,
                    "url": f"https://cwe.mitre.org/data/definitions/{cid}.html",
                }
            )
    return sorted(out, key=lambda e: int(e["id"].split("-", 1)[1]))


def capec_entries(raw_xml: bytes) -> list[dict]:
    root = ET.fromstring(raw_xml)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0][1:]
    tag = lambda name: f"{{{ns}}}{name}" if ns else name

    out: list[dict] = []
    for ap in root.findall(f".//{tag('Attack_Pattern')}"):
        cid = (ap.attrib.get("ID") or "").strip()
        if not cid.isdigit():
            continue
        status = (ap.attrib.get("Status") or "").strip()
        if status == "Deprecated":
            continue
        name = (ap.attrib.get("Name") or "").strip()
        if not name:
            continue
        abstraction = (ap.attrib.get("Abstraction") or "").strip()
        desc_el = ap.find(tag("Description"))
        raw_desc = "".join(desc_el.itertext()) if desc_el is not None else ""
        description, truncated = clip(raw_desc, MAX_CAPEC_DESCRIPTION)
        out.append(
            {
                "id": f"CAPEC-{cid}",
                "name": name,
                "category": [abstraction] if abstraction else [],
                "status": status,
                "description": description,
                "truncated": truncated,
                "url": f"https://capec.mitre.org/data/definitions/{cid}.html",
            }
        )
    return sorted(out, key=lambda e: int(e["id"].split("-", 1)[1]))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def write_licenses(selected: set[str]) -> None:
    LICENSES.mkdir(parents=True, exist_ok=True)
    if "attack" in selected:
        (LICENSES / "ATTACK-LICENSE.txt").write_bytes(fetch(ATTACK_LICENSE_URL).replace(b"\r\n", b"\n"))
    if "wstg" in selected:
        (LICENSES / "WSTG-LICENSE.txt").write_bytes(fetch(WSTG_LICENSE_URL).replace(b"\r\n", b"\n"))
    if "cwe" in selected:
        (LICENSES / "CWE-TERMS.html").write_bytes(fetch(CWE_TERMS_URL).replace(b"\r\n", b"\n"))
        (LICENSES / "CWE-TERMS.txt").write_text(CWE_TERMS_TEXT, encoding="utf-8", newline="\n")
        (LICENSES / "CWE-TERMS.url").write_text(CWE_TERMS_URL + "\n", encoding="utf-8", newline="\n")
    if "capec" in selected:
        (LICENSES / "CAPEC-TERMS.html").write_bytes(fetch(CAPEC_TERMS_URL).replace(b"\r\n", b"\n"))
        (LICENSES / "CAPEC-TERMS.txt").write_text(CAPEC_TERMS_TEXT, encoding="utf-8", newline="\n")
        (LICENSES / "CAPEC-TERMS.url").write_text(CAPEC_TERMS_URL + "\n", encoding="utf-8", newline="\n")


SOURCE_SPECS = [
    (
        "attack",
        "MITRE ATT&CK Enterprise",
        "MITRE ATT&CK Terms of Use",
        ATTACK_URL,
        ATTACK_LICENSE_URL,
        attack_entries,
    ),
    (
        "wstg",
        "OWASP Web Security Testing Guide",
        "CC-BY-SA-4.0",
        WSTG_URL,
        WSTG_LICENSE_URL,
        wstg_entries,
    ),
    (
        "cwe",
        "MITRE Common Weakness Enumeration",
        "MITRE CWE Terms of Use",
        CWE_URL,
        CWE_TERMS_URL,
        cwe_entries,
    ),
    (
        "capec",
        "MITRE Common Attack Pattern Enumeration and Classification",
        "MITRE CAPEC Terms of Use",
        CAPEC_URL,
        CAPEC_TERMS_URL,
        capec_entries,
    ),
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    valid = [s[0] for s in SOURCE_SPECS]
    parser = argparse.ArgumentParser(description="Build embedded knowledge packs.")
    parser.add_argument(
        "--sources",
        default=",".join(valid),
        help=f"Comma-separated sources to fetch and rebuild (default: {','.join(valid)})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    valid_names = [s[0] for s in SOURCE_SPECS]
    selected = [s.strip().lower() for s in args.sources.split(",") if s.strip()]
    unknown = [s for s in selected if s not in valid_names]
    if not selected or unknown:
        raise SystemExit(f"unknown or empty sources: {unknown or selected} (valid: {', '.join(valid_names)})")
    selected_set = set(selected)

    retrieved = date.today().isoformat()
    manifest_path = DATA / "sources.json"
    existing_by_source: dict[str, dict] = {}
    if manifest_path.exists() and selected_set != set(valid_names):
        prev = json.loads(manifest_path.read_text(encoding="utf-8"))
        for item in prev.get("sources", []):
            if isinstance(item, dict) and item.get("source"):
                existing_by_source[item["source"]] = item

    built_counts: list[tuple[str, int]] = []
    updated_manifest_entries: dict[str, dict] = dict(existing_by_source)

    for source, title, license_name, url, license_url, parser in SOURCE_SPECS:
        if source not in selected_set:
            continue
        raw = fetch(url)
        entries = parser(raw)
        if not entries:
            raise SystemExit(f"source {source!r} produced no entries")
        sha256 = digest(raw)
        write_json(
            PACK_DIR / f"{source}.json",
            {
                "source": source,
                "title": title,
                "license": license_name,
                "license_url": license_url,
                "source_url": url,
                "retrieved_at": retrieved,
                "sha256": sha256,
                "entries": entries,
            },
        )
        updated_manifest_entries[source] = {
            "source": source,
            "title": title,
            "license": license_name,
            "license_url": license_url,
            "source_url": url,
            "retrieved_at": retrieved,
            "sha256": sha256,
            "entries": len(entries),
            "data_file": f"crates/apex-knowledge/data/{source}.json",
        }
        built_counts.append((source, len(entries)))

    manifest = {
        "generated_at": retrieved,
        "sources": [
            updated_manifest_entries[name]
            for name in valid_names
            if name in updated_manifest_entries
        ],
    }
    write_json(manifest_path, manifest)
    write_licenses(selected_set)

    for source, count in built_counts:
        print(f"{source + ':':8s} {count} entries")
    print(f"wrote {PACK_DIR}, {DATA} and {LICENSES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
