import requests
import datetime
import time
import logging
from src import config

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def fetch_recent_nvd_cves(days=1):
    """
    Fetch CVEs published or modified in the last 'days' from NVD API v2.
    Uses NVD_API_KEY from config if available.
    """
    logger.info(f"Fetching recent CVEs from NVD API (last {days} days)...")
    
    headers = {}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY
        
    end_date = datetime.datetime.utcnow()
    start_date = end_date - datetime.timedelta(days=days)
    
    # NVD API v2 expects dates in format: YYYY-MM-DDTHH:MM:SS.000
    # Wait, we must make sure the fractional seconds are exactly 3 digits, or just omit/include it.
    # The standard format is: YYYY-MM-DDTHH:MM:SS (e.g. 2026-05-23T15:00:00.000)
    start_str = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
    end_str = end_date.strftime("%Y-%m-%dT%H:%M:%S.000")
    
    params = {
        "lastModStartDate": start_str,
        "lastModEndDate": end_str
    }
    
    retries = 3
    delay = 2
    
    for attempt in range(retries):
        try:
            # Respect rate limiting: wait slightly if without API key
            if not config.NVD_API_KEY:
                time.sleep(6)  # NVD without API key rate limit is 5 requests per minute
                
            response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=20)
            
            if response.status_code == 403:
                logger.warning("NVD API returned 403 Forbidden. Retrying with delay...")
                time.sleep(delay * 2)
                continue
                
            response.raise_for_status()
            data = response.json()
            
            vulnerabilities = data.get("vulnerabilities", [])
            logger.info(f"Successfully fetched {len(vulnerabilities)} CVEs from NVD API.")
            return vulnerabilities
            
        except Exception as e:
            logger.error(f"Attempt {attempt + 1} failed fetching NVD CVEs: {e}")
            if attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
            else:
                break
                
    return []
