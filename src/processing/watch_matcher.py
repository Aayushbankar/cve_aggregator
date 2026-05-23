import re
import logging
from src import database

logger = logging.getLogger(__name__)

def check_watchlist_match(vuln):
    """
    Check if the vulnerability details match any technologies in the user's watchlist.
    Returns a list of matched technology names.
    """
    watchlist = database.get_watchlist()
    if not watchlist:
        return []
        
    matched_techs = []
    
    # Extract fields for matching and normalize
    description = vuln.get("description", "").lower()
    vendor = vuln.get("vendor", "").lower()
    product = vuln.get("product", "").lower()
    cve_id = vuln.get("cve_id", "")
    
    for tech in watchlist:
        tech_lower = tech.lower().strip()
        if not tech_lower:
            continue
            
        # Compile word-boundary regex to prevent partial substring false positives
        # E.g. 'npm' matching 'development' or 'linux' matching 'linuxes'
        pattern = re.compile(rf"\b{re.escape(tech_lower)}\b", re.IGNORECASE)
        
        match_found = False
        
        # Match against description, vendor, or product
        if pattern.search(description):
            match_found = True
        elif pattern.search(vendor):
            match_found = True
        elif pattern.search(product):
            match_found = True
        # Direct substring fallback for vendor/product just in case they don't contain standard word separators
        elif tech_lower in vendor or tech_lower in product:
            match_found = True
            
        if match_found:
            matched_techs.append(tech)
            
            # Log alert in database
            alert_type = f"Watchlist Match: {tech.upper()}"
            added = database.add_alert(cve_id, alert_type)
            if added:
                logger.warning(f"ALERT! {cve_id} matches watched technology: {tech.upper()}")
                
    # Also trigger an alert for extreme Critical vulnerabilities (CVSS >= 9.0)
    # E.g. automatic general alert for high-risk vulnerabilities
    cvss = vuln.get("cvss_score")
    if cvss is not None and cvss >= 9.0:
        database.add_alert(cve_id, "Critical Severity (CVSS >= 9.0)")
        
    # Also trigger alert for KEV additions
    if vuln.get("kev_status"):
        database.add_alert(cve_id, "CISA KEV Listing")
        
    return matched_techs
