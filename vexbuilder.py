#!/usr/bin/env python3
"""vex-builder: build a CycloneDX 1.5 VEX document from a CycloneDX SBOM and a CSV of decisions.

Usage: python3 vexbuilder.py SBOM.json DECISIONS.csv [-o OUT.json]

CSV columns: vuln_id, component, status, justification, detail
  component      "name@version" or a bom-ref or a purl, as it appears in the SBOM
  status         affected | not_affected | under_investigation | fixed
  justification  required for not_affected (CycloneDX justification, see JUSTIFICATIONS)
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone

STATE = {"affected": "exploitable", "not_affected": "not_affected", "under_investigation": "in_triage", "fixed": "resolved"}
JUSTIFICATIONS = {"code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
                  "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control"}


class VexError(ValueError):
    pass


def source_for(vuln_id: str) -> dict:
    v = vuln_id.upper()
    if v.startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v}"}
    if v.startswith("GHSA-"):
        return {"name": "GitHub Advisory Database", "url": f"https://github.com/advisories/{v}"}
    return {"name": "Other"}


def index_components(sbom: dict) -> dict[str, str]:
    """Maps every way of naming a component (bom-ref, purl, name@version) to its bom-ref."""
    idx: dict[str, str] = {}
    for c in sbom.get("components", []):
        ref = c.get("bom-ref") or c.get("purl") or f"{c.get('name')}@{c.get('version')}"
        for key in (c.get("bom-ref"), c.get("purl"), f"{c.get('name')}@{c.get('version')}"):
            if key:
                idx[key] = ref
    return idx


def build(sbom: dict, rows: list[dict]) -> dict:
    idx = index_components(sbom)
    grouped: dict[tuple, dict] = {}
    errors = []
    for n, r in enumerate(rows, 2):
        vid, comp, status = r["vuln_id"].strip(), r["component"].strip(), r["status"].strip()
        just, detail = (r.get("justification") or "").strip(), (r.get("detail") or "").strip()
        if comp not in idx:
            errors.append(f"line {n}: component '{comp}' not found in the SBOM")
            continue
        if status not in STATE:
            errors.append(f"line {n}: unknown status '{status}' (use {', '.join(STATE)})")
            continue
        if status == "not_affected" and just not in JUSTIFICATIONS:
            errors.append(f"line {n}: 'not_affected' needs a justification from: {', '.join(sorted(JUSTIFICATIONS))}")
            continue
        if status != "not_affected" and just:
            errors.append(f"line {n}: justification only applies to 'not_affected'")
            continue
        key = (vid, status, just, detail)
        entry = grouped.setdefault(key, {"id": vid, "source": source_for(vid),
                                         "analysis": {"state": STATE[status], **({"justification": just} if just else {}),
                                                      **({"detail": detail} if detail else {})},
                                         "affects": []})
        ref = {"ref": idx[comp]}
        if ref not in entry["affects"]:
            entry["affects"].append(ref)
    if errors:
        raise VexError("\n".join(errors))
    meta_comp = (sbom.get("metadata") or {}).get("component")
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         **({"component": meta_comp} if meta_comp else {})},
            "vulnerabilities": list(grouped.values())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build a CycloneDX VEX from an SBOM and a decisions CSV")
    ap.add_argument("sbom")
    ap.add_argument("decisions")
    ap.add_argument("-o", "--out", default="vex.json")
    a = ap.parse_args(argv)
    with open(a.sbom, encoding="utf-8") as f:
        sbom = json.load(f)
    with open(a.decisions, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    try:
        vex = build(sbom, rows)
    except VexError as e:
        print(e, file=sys.stderr)
        return 1
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(vex, f, indent=2, ensure_ascii=False)
    print(f"{len(vex['vulnerabilities'])} vulnerability statements written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
