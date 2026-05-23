import feedparser
import re
import logging

logger = logging.getLogger(__name__)

GITHUB_ADVISORY_FEED_URL = "https://github.com/advisories.atom"

def fetch_github_advisories():
    """
    Fetch the latest GitHub Security Advisories from their public Atom feed.
    No authentication required. Returns a list of standardized advisory entries.
    """
    logger.info("Fetching GitHub Security Advisories Atom feed...")
    try:
        feed = feedparser.parse(GITHUB_ADVISORY_FEED_URL)
        entries = feed.entries
        
        advisories = []
        for entry in entries:
            # Try to extract CVE ID from title or description
            cve_id = None
            title = entry.get("title", "")
            
            # Match patterns like "CVE-YYYY-NNNNNNN"
            cve_match = re.search(r"CVE-\d{4}-\d{4,7}", title, re.IGNORECASE)
            if cve_match:
                cve_id = cve_match.group(0).upper()
            
            # If no CVE in title, try summary/content
            summary = entry.get("summary", "")
            if not cve_id:
                cve_match = re.search(r"CVE-\d{4}-\d{4,7}", summary, re.IGNORECASE)
                if cve_match:
                    cve_id = cve_match.group(0).upper()
            
            # If still no CVE ID, skip or treat GHSA as identifier if needed.
            # But since this is a CVE Aggregator, we require a CVE ID.
            if not cve_id:
                continue
                
            advisories.append({
                "cve_id": cve_id,
                "title": title,
                "description": summary,
                "published_date": entry.get("updated", entry.get("published", "")),
                "link": entry.get("link", ""),
                "ghsa_id": entry.get("id", "")
            })
            
        logger.info(f"Successfully fetched and parsed {len(advisories)} GitHub security advisories.")
        return advisories
    except Exception as e:
        logger.error(f"Error fetching GitHub Security Advisories: {e}")
        return []
