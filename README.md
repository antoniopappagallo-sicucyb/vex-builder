# vex-builder

A small command-line tool that turns a plain **decisions table** (CSV) into a **CycloneDX 1.5 VEX** document, checked against your **SBOM**.

VEX (Vulnerability Exploitability eXchange) states whether a known vulnerability actually affects your product. Writing it by hand is error-prone, so this tool checks the usual mistakes before it writes anything.

## What it checks
- every component named in the table exists in the SBOM
- every status is one of `affected`, `not_affected`, `under_investigation`, `fixed`
- `not_affected` always carries a valid CycloneDX justification
- a justification is not attached to any other status
- identical statements for several components are merged into one entry

## Use
```
python3 vexbuilder.py examples/sbom.json examples/decisions.csv -o vex.json
```

Decisions table columns: `vuln_id, component, status, justification, detail`. The component can be `name@version`, a purl or a bom-ref.

## Status mapping
| Table | CycloneDX |
|---|---|
| affected | exploitable |
| not_affected | not_affected |
| under_investigation | in_triage |
| fixed | resolved |

## Tests
```
pip install pytest
python3 -m pytest -q
```

## Limits
- Reads CycloneDX JSON SBOMs only (no SPDX yet).
- Does not decide anything for you: it records the decisions you give it, with the evidence you write in `detail`.
- The example data is invented (CVE-2099-xxxx).

## Licence
MIT
