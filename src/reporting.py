import json
import csv
import datetime
from pathlib import Path

def generate_markdown_report(vulns, title="Vulnerability Intelligence Report"):
    """Generate a clean, structured Markdown report of vulnerabilities."""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Calculate quick stats
    total = len(vulns)
    critical = sum(1 for v in vulns if v.get("severity") == "CRITICAL")
    high = sum(1 for v in vulns if v.get("severity") == "HIGH")
    kev_count = sum(1 for v in vulns if v.get("kev_status") == 1)
    
    md = []
    md.append(f"# {title}")
    md.append(f"**Generated on:** {now}  ")
    md.append(f"**Total CVEs:** {total} | **Critical:** {critical} | **High:** {high} | **CISA KEV Listing:** {kev_count}\n")
    
    md.append("## Summary Statistics")
    md.append("| Severity | Count |")
    md.append("| --- | --- |")
    md.append(f"| 🔴 CRITICAL | {critical} |")
    md.append(f"| 🟠 HIGH | {high} |")
    md.append(f"| 🟡 MEDIUM | {sum(1 for v in vulns if v.get('severity') == 'MEDIUM')} |")
    md.append(f"| 🟢 LOW | {sum(1 for v in vulns if v.get('severity') == 'LOW')} |")
    md.append(f"| ⚪ UNKNOWN | {sum(1 for v in vulns if v.get('severity') == 'UNKNOWN')} |")
    md.append("")
    
    md.append("## Vulnerability List")
    if not vulns:
        md.append("*No vulnerabilities matched the report criteria.*")
    else:
        md.append("| CVE ID | Severity | CVSS | KEV? | Vendor / Product | Published Date | Description |")
        md.append("| --- | --- | --- | --- | --- | --- | --- |")
        for v in vulns:
            cve_id = v.get("cve_id", "Unknown")
            severity = v.get("severity", "UNKNOWN")
            cvss = v.get("cvss_score")
            cvss_str = f"{cvss:.1f}" if cvss is not None else "N/A"
            kev = "⚠️ YES" if v.get("kev_status") == 1 else "No"
            vendor = v.get("vendor", "unknown")
            product = v.get("product", "unknown")
            published = v.get("published_date", "")[:10]
            
            # Truncate description for readability in table
            desc = v.get("description", "")
            if len(desc) > 120:
                desc = desc[:117] + "..."
            desc = desc.replace("\n", " ").replace("|", "\\|")
            
            # Markdown link for CVE
            cve_link = f"[{cve_id}](https://nvd.nist.gov/vuln/detail/{cve_id})"
            
            md.append(f"| {cve_link} | {severity} | {cvss_str} | {kev} | `{vendor}` / `{product}` | {published} | {desc} |")
            
    return "\n".join(md)

def generate_csv_report(vulns, output_file_path):
    """Write list of vulnerabilities into a flat CSV format."""
    keys = ["cve_id", "severity", "cvss_score", "kev_status", "exploit_status", "vendor", "product", "published_date", "description"]
    
    with open(output_file_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for v in vulns:
            # Standardize output types
            row = v.copy()
            row["kev_status"] = "YES" if v.get("kev_status") == 1 else "NO"
            row["exploit_status"] = "YES" if v.get("exploit_status") == 1 else "NO"
            writer.writerow(row)

def export_report(vulns, format_type, output_path, report_title="Vulnerability Report"):
    """Export vulnerabilities in the requested format (markdown, csv, json) to a file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    if format_type.lower() == "markdown":
        content = generate_markdown_report(vulns, report_title)
        path.write_text(content, encoding="utf-8")
    elif format_type.lower() == "csv":
        generate_csv_report(vulns, path)
    elif format_type.lower() == "json":
        # Format references properly
        export_data = []
        for v in vulns:
            d = v.copy()
            # Clean up sqlite reference list
            if "references_list" in d:
                del d["references_list"]
            export_data.append(d)
        path.write_text(json.dumps(export_data, indent=2), encoding="utf-8")
    else:
        raise ValueError(f"Unsupported report format: {format_type}")
        
    return str(path)
