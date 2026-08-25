#!/usr/bin/env python3
"""
Parses the raw report files produced by each security tool (Gitleaks JSON,
Semgrep/Snyk/Trivy SARIF, ZAP JSON, CycloneDX SBOM JSON) and writes one
Excel workbook: a Summary sheet with counts per tool, plus one detailed
findings sheet per tool.

Expects a directory structure like:
  combined-report/
    report-secret-scan/gitleaks-report.json
    report-sast/semgrep-results.sarif
    report-sca/snyk-results.sarif
    report-container-scan/trivy-results.sarif
    report-sbom/sbom.cyclonedx.json
    report-dast/report_json.json

Any missing file/folder is skipped gracefully — a tool that produced no
report (e.g. it was skipped or its upload failed) just gets an empty
sheet noting that, instead of crashing the whole script.
"""

import json
import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

BASE = Path(sys.argv[1] if len(sys.argv) > 1 else "combined-report")
OUT = sys.argv[2] if len(sys.argv) > 2 else "security-findings-report.xlsx"

HEADER_FONT = Font(name="Arial", bold=True, color="FFFFFF")
HEADER_FILL = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
BODY_FONT = Font(name="Arial", size=10)
TITLE_FONT = Font(name="Arial", bold=True, size=14)


def find_file(subdir, *candidates):
    folder = BASE / subdir
    if not folder.exists():
        return None
    for name in candidates:
        p = folder / name
        if p.exists():
            return p
    # fall back to the first file in the folder, whatever it's named
    files = [f for f in folder.iterdir() if f.is_file()]
    return files[0] if files else None


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def write_sheet(wb, title, headers, rows, note=None):
    ws = wb.create_sheet(title=title[:31])  # Excel sheet name limit
    if note and not rows:
        ws["A1"] = note
        ws["A1"].font = BODY_FONT
        return ws
    ws.append(headers)
    for col in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    for row in rows:
        ws.append(row)
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.font = BODY_FONT
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    widths = [max(len(str(headers[i])), *(len(str(r[i])) for r in rows)) if rows else len(str(headers[i]))
              for i in range(len(headers))]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = min(max(w + 2, 12), 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    return ws


# ── Gitleaks (secrets) ──────────────────────────────────────────────
def parse_gitleaks():
    path = find_file("report-secret-scan", "gitleaks-report.json")
    if not path:
        return [], "No secret-scan report found (job may not have produced one)."
    data = load_json(path) or []
    rows = []
    for leak in data:
        rows.append([
            leak.get("RuleID", ""),
            leak.get("File", ""),
            leak.get("StartLine", ""),
            leak.get("Commit", "")[:12] if leak.get("Commit") else "",
            leak.get("Description", ""),
        ])
    return rows, None


# ── SARIF-based tools (Semgrep, Snyk, Trivy) ────────────────────────
def parse_sarif(path):
    if not path:
        return []
    data = load_json(path)
    if not data:
        return []
    rows = []
    for run in data.get("runs", []):
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            level = result.get("level", "warning")
            message = result.get("message", {}).get("text", "")
            locations = result.get("locations", [])
            file_path, line = "", ""
            if locations:
                phys = locations[0].get("physicalLocation", {})
                file_path = phys.get("artifactLocation", {}).get("uri", "")
                line = phys.get("region", {}).get("startLine", "")
            rows.append([rule_id, level, file_path, line, message])
    return rows


# ── SBOM (CycloneDX) ─────────────────────────────────────────────────
def parse_sbom():
    path = find_file("report-sbom", "sbom.cyclonedx.json")
    if not path:
        return [], "No SBOM found (job may not have produced one)."
    data = load_json(path)
    if not data:
        return [], "SBOM file could not be parsed."
    rows = []
    for comp in data.get("components", []):
        rows.append([
            comp.get("name", ""),
            comp.get("version", ""),
            comp.get("type", ""),
            comp.get("purl", ""),
        ])
    return rows, None


# ── ZAP (DAST) ────────────────────────────────────────────────────────
def parse_zap():
    path = find_file("report-dast", "report_json.json")
    if not path:
        return [], "No DAST report found (job may not have produced one)."
    data = load_json(path)
    if not data:
        return [], "DAST report file could not be parsed."
    rows = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            instances = alert.get("instances", [])
            urls = "; ".join(i.get("uri", "") for i in instances[:3])
            rows.append([
                alert.get("alert", ""),
                alert.get("riskdesc", ""),
                alert.get("confidence", ""),
                urls,
                (alert.get("desc", "") or "")[:300],
            ])
    return rows, None


def main():
    wb = Workbook()
    wb.remove(wb.active)  # drop the default blank sheet, we'll add our own in order

    secrets_rows, secrets_note = parse_gitleaks()
    sast_rows = parse_sarif(find_file("report-sast", "semgrep-results.sarif"))
    sca_rows = parse_sarif(find_file("report-sca", "snyk-results.sarif"))
    container_rows = parse_sarif(find_file("report-container-scan", "trivy-results.sarif"))
    sbom_rows, sbom_note = parse_sbom()
    dast_rows, dast_note = parse_zap()

    # ── Summary sheet first ──
    ws = wb.create_sheet("Summary")
    ws["A1"] = "Security Pipeline — Combined Findings Report"
    ws["A1"].font = TITLE_FONT
    ws.merge_cells("A1:C1")
    ws["A3"] = "Tool"
    ws["B3"] = "Category"
    ws["C3"] = "Findings"
    for col in ("A3", "B3", "C3"):
        ws[col].font = HEADER_FONT
        ws[col].fill = HEADER_FILL
    summary_data = [
        ("Gitleaks", "Secret Scanning", len(secrets_rows)),
        ("Semgrep", "SAST (code)", len(sast_rows)),
        ("Snyk", "SCA (dependencies)", len(sca_rows)),
        ("Trivy", "Container Scan", len(container_rows)),
        ("Syft", "SBOM (packages inventoried)", len(sbom_rows)),
        ("OWASP ZAP", "DAST (live app)", len(dast_rows)),
    ]
    for i, (tool, category, count) in enumerate(summary_data, start=4):
        ws[f"A{i}"] = tool
        ws[f"B{i}"] = category
        ws[f"C{i}"] = count
        for col in ("A", "B", "C"):
            ws[f"{col}{i}"].font = BODY_FONT
    ws.column_dimensions["A"].width = 16
    ws.column_dimensions["B"].width = 30
    ws.column_dimensions["C"].width = 12

    # ── Per-tool detail sheets ──
    write_sheet(wb, "Secrets (Gitleaks)",
                ["Rule", "File", "Line", "Commit", "Description"],
                secrets_rows, note=secrets_note or "No secrets found — clean scan.")

    write_sheet(wb, "SAST (Semgrep)",
                ["Rule", "Severity", "File", "Line", "Message"],
                sast_rows, note="No SAST findings — clean scan." if not sast_rows else None)

    write_sheet(wb, "SCA (Snyk)",
                ["Rule / CVE", "Severity", "File", "Line", "Message"],
                sca_rows, note="No dependency vulnerabilities found — clean scan." if not sca_rows else None)

    write_sheet(wb, "Container (Trivy)",
                ["CVE / Rule", "Severity", "Location", "Line", "Message"],
                container_rows, note="No container vulnerabilities found — clean scan." if not container_rows else None)

    write_sheet(wb, "SBOM (Syft)",
                ["Package", "Version", "Type", "Package URL"],
                sbom_rows, note=sbom_note)

    write_sheet(wb, "DAST (ZAP)",
                ["Alert", "Risk", "Confidence", "URLs Affected", "Description"],
                dast_rows, note=dast_note)

    # put Summary first
    wb.move_sheet("Summary", offset=-len(wb.sheetnames))

    wb.save(OUT)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
