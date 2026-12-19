import json
from pathlib import Path

import pytest

import vexbuilder as vb

EX = Path(__file__).resolve().parent.parent / "examples"


def load():
    import csv
    sbom = json.loads((EX / "sbom.json").read_text())
    rows = list(csv.DictReader((EX / "decisions.csv").open(newline="")))
    return sbom, rows


def test_builds_and_groups_same_statement():
    sbom, rows = load()
    vex = vb.build(sbom, rows)
    by_id = {v["id"]: v for v in vex["vulnerabilities"]}
    assert len(by_id["CVE-2099-0002"]["affects"]) == 2
    assert by_id["CVE-2099-0001"]["analysis"]["state"] == "exploitable"
    assert by_id["CVE-2099-0003"]["analysis"]["state"] == "in_triage"
    assert by_id["CVE-2099-0002"]["analysis"]["justification"] == "code_not_present"


def test_unknown_component_rejected():
    sbom, rows = load()
    rows[0]["component"] = "nothing@1"
    with pytest.raises(vb.VexError, match="not found"):
        vb.build(sbom, rows)


def test_not_affected_needs_justification():
    sbom, rows = load()
    rows[1]["justification"] = ""
    with pytest.raises(vb.VexError, match="needs a justification"):
        vb.build(sbom, rows)


def test_justification_only_for_not_affected():
    sbom, rows = load()
    rows[0]["justification"] = "code_not_present"
    with pytest.raises(vb.VexError, match="only applies"):
        vb.build(sbom, rows)
