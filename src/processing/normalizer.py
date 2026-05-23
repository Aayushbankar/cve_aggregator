import re
import html
from datetime import datetime

def clean_html(raw_html):
    """Remove HTML tags from description string and unescape HTML entities."""
    if not raw_html:
        return ""
    # Remove HTML tags
    clean_text = re.sub(r'<[^>]*>', '', raw_html)
    # Unescape HTML entities (e.g., &quot; to ")
    return html.unescape(clean_text).strip()

def parse_iso_date(date_str):
    """Parse various date formats and return standardized ISO string (YYYY-MM-DDTHH:MM:SS)."""
    if not date_str:
        return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S")
        
    # Standardize format
    date_str = date_str.replace("Z", "")
    
    formats = [
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d"
    ]
    
    for fmt in formats:
        try:
            dt = datetime.strptime(date_str[:19] if fmt != "%Y-%m-%d" else date_str, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue
            
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S")

def extract_cpe_vendor_product(configurations):
    """Extract vendor and product name from NVD configuration CPE strings."""
    if not configurations:
        return "unknown", "unknown"
        
    for config in configurations:
        nodes = config.get("nodes", [])
        for node in nodes:
            cpe_matches = node.get("cpeMatch", [])
            for match in cpe_matches:
                cpe_uri = match.get("criteria", "")
                # CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
                parts = cpe_uri.split(":")
                if len(parts) >= 5:
                    vendor = parts[3]
                    product = parts[4]
                    if vendor and product:
                        return vendor, product
                        
    return "unknown", "unknown"

def normalize_nvd_cve(nvd_entry):
    """Normalize a raw CVE record from NVD API v2.0."""
    cve = nvd_entry.get("cve", {})
    cve_id = cve.get("id")
    
    # Extract description (English)
    descriptions = cve.get("descriptions", [])
    desc_text = ""
    for d in descriptions:
        if d.get("lang") == "en":
            desc_text = d.get("value", "")
            break
    if not desc_text and descriptions:
        desc_text = descriptions[0].get("value", "")
        
    # Extract CVSS Score and Severity
    cvss_score = None
    severity = "UNKNOWN"
    
    metrics = cve.get("metrics", {})
    # Check CVSS V3.1 first, then V3.0, then V2
    cvss_data = None
    if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
        cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
    elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
        cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
    elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
        cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
        
    if cvss_data:
        cvss_score = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity", "UNKNOWN").upper()
        
    # If severity is still unknown but we have a score, infer it
    if severity == "UNKNOWN" and cvss_score is not None:
        if cvss_score >= 9.0:
            severity = "CRITICAL"
        elif cvss_score >= 7.0:
            severity = "HIGH"
        elif cvss_score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"
            
    # Extract references
    references = [ref.get("url", "") for ref in cve.get("references", []) if ref.get("url")]
    
    # Extract vendor and product
    vendor, product = extract_cpe_vendor_product(cve.get("configurations", []))
    
    published_date = parse_iso_date(cve.get("published", ""))
    
    return {
        "cve_id": cve_id,
        "description": desc_text,
        "cvss_score": cvss_score,
        "severity": severity,
        "kev_status": False,  # Will be enriched by CISA KEV feed
        "exploit_status": False,
        "vendor": vendor,
        "product": product,
        "published_date": published_date,
        "references": references
    }

def normalize_cisa_kev(cisa_entry):
    """Normalize a raw CISA KEV feed entry."""
    cve_id = cisa_entry.get("cveID")
    desc = cisa_entry.get("shortDescription", "")
    vendor = cisa_entry.get("vendorProject", "unknown")
    product = cisa_entry.get("product", "unknown")
    published_date = parse_iso_date(cisa_entry.get("dateAdded", ""))
    
    notes = cisa_entry.get("notes", "")
    references = [notes] if notes else []
    
    # CISA KEV entries are known exploited vulnerabilities
    return {
        "cve_id": cve_id,
        "description": clean_html(desc),
        "cvss_score": None,  # Will be enriched by NVD
        "severity": "HIGH",  # Default high severity for exploited vulns
        "kev_status": True,
        "exploit_status": True,
        "vendor": vendor.lower(),
        "product": product.lower(),
        "published_date": published_date,
        "references": references
    }

def normalize_github_advisory(gh_entry):
    """Normalize a parsed GitHub Security Advisory entry."""
    desc = clean_html(gh_entry.get("description", ""))
    # Remove large code blocks or markdown blocks from RSS output to keep description concise
    if len(desc) > 800:
        desc = desc[:797] + "..."
        
    cve_id = gh_entry.get("cve_id")
    published_date = parse_iso_date(gh_entry.get("published_date", ""))
    references = [gh_entry["link"]] if gh_entry.get("link") else []
    
    # Try to infer vendor/product from title, e.g. "[GHSA-xxx] Affected: npm package 'xyz'"
    title = gh_entry.get("title", "")
    vendor = "unknown"
    product = "unknown"
    
    # Extract package name from GitHub title if possible (e.g. "affected npm package 'xyz'")
    match = re.search(r"package\s+'([^']+)'|package\s+\"([^\"]+)\"", title, re.IGNORECASE)
    if match:
        package_name = match.group(1) or match.group(2)
        if package_name:
            product = package_name.lower()
            
    # Try to see if NPM or other package ecosystem is named in title
    eco_match = re.search(r"\b(npm|pypi|nuget|rubygems|go|composer|maven)\b", title, re.IGNORECASE)
    if eco_match:
        vendor = eco_match.group(0).lower()
        
    return {
        "cve_id": cve_id,
        "description": desc,
        "cvss_score": None,  # Will be enriched by NVD
        "severity": "UNKNOWN",
        "kev_status": False,
        "exploit_status": True, # Public security advisories have exploit/advisory details
        "vendor": vendor,
        "product": product,
        "published_date": published_date,
        "references": references
    }
