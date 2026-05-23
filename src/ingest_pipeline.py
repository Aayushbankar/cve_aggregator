import logging
from src import database
from src.ingestion import cisa_client, nvd_client, github_client
from src.processing import normalizer, prioritizer, watch_matcher

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)

def run_ingest_pipeline(days=1):
    """
    Orchestrate the ingestion, normalization, enrichment, prioritization,
    watchlist matching, and persistence for all three vulnerability feeds.
    """
    logger.info("Starting CVE intelligence ingestion pipeline...")
    
    # Initialize the database schema and default watchlist
    database.init_db()
    
    stats = {
        "cisa_fetched": 0,
        "nvd_fetched": 0,
        "github_fetched": 0,
        "total_processed": 0,
        "alerts_logged": 0
    }
    
    # 1. Fetch & process CISA KEV entries
    try:
        cisa_entries = cisa_client.fetch_cisa_kev()
        stats["cisa_fetched"] = len(cisa_entries)
        
        for entry in cisa_entries:
            # Normalize
            vuln = normalizer.normalize_cisa_kev(entry)
            
            # Enrich & Prioritize
            level, score = prioritizer.calculate_priority(vuln)
            vuln["severity"] = level
            vuln["cvss_score"] = score
            
            # Save to Database
            database.save_vulnerability(vuln)
            
            # Match watchlists and generate alerts
            matches = watch_matcher.check_watchlist_match(vuln)
            if matches:
                stats["alerts_logged"] += 1
                
            stats["total_processed"] += 1
    except Exception as e:
        logger.error(f"Failed to process CISA KEV feed: {e}")
        
    # 2. Fetch & process NVD entries
    try:
        nvd_entries = nvd_client.fetch_recent_nvd_cves(days=days)
        stats["nvd_fetched"] = len(nvd_entries)
        
        for entry in nvd_entries:
            # Normalize
            vuln = normalizer.normalize_nvd_cve(entry)
            
            # Enrich & Prioritize
            level, score = prioritizer.calculate_priority(vuln)
            vuln["severity"] = level
            vuln["cvss_score"] = score
            
            # Save to Database
            database.save_vulnerability(vuln)
            
            # Match watchlists and generate alerts
            matches = watch_matcher.check_watchlist_match(vuln)
            if matches:
                stats["alerts_logged"] += 1
                
            stats["total_processed"] += 1
    except Exception as e:
        logger.error(f"Failed to process NVD API feed: {e}")
        
    # 3. Fetch & process GitHub Advisories entries
    try:
        gh_entries = github_client.fetch_github_advisories()
        stats["github_fetched"] = len(gh_entries)
        
        for entry in gh_entries:
            # Normalize
            vuln = normalizer.normalize_github_advisory(entry)
            
            # Enrich & Prioritize
            level, score = prioritizer.calculate_priority(vuln)
            vuln["severity"] = level
            vuln["cvss_score"] = score
            
            # Save to Database
            database.save_vulnerability(vuln)
            
            # Match watchlists and generate alerts
            matches = watch_matcher.check_watchlist_match(vuln)
            if matches:
                stats["alerts_logged"] += 1
                
            stats["total_processed"] += 1
    except Exception as e:
        logger.error(f"Failed to process GitHub Security Advisories feed: {e}")
        
    logger.info("Ingestion pipeline run complete!")
    logger.info(f"Summary: {stats}")
    return stats

if __name__ == "__main__":
    run_ingest_pipeline(days=1)
