import requests
import logging

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def fetch_cisa_kev():
    """
    Fetch the Known Exploited Vulnerabilities (KEV) JSON feed from CISA.
    Returns a list of vulnerability dictionaries.
    """
    logger.info("Fetching CISA KEV feed...")
    try:
        response = requests.get(CISA_KEV_URL, timeout=15)
        response.raise_for_status()
        data = response.json()
        
        vulnerabilities = data.get("vulnerabilities", [])
        logger.info(f"Successfully fetched {len(vulnerabilities)} CISA KEV entries.")
        return vulnerabilities
    except Exception as e:
        logger.error(f"Error fetching CISA KEV feed: {e}")
        return []
