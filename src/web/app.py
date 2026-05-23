import sys
import os
import logging
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash
from apscheduler.schedulers.background import BackgroundScheduler

# Ensure python path includes project root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from src import database, config, ingest_pipeline

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = "cve_aggregator_secret_key_change_me_in_production"

# Initialize scheduler
scheduler = BackgroundScheduler()

def background_ingest_job():
    """Background job executed periodically to fetch feed updates."""
    logger.info("Executing scheduled background ingestion...")
    try:
        stats = ingest_pipeline.run_ingest_pipeline(days=1)
        logger.info(f"Scheduled ingestion complete: {stats}")
    except Exception as e:
        logger.error(f"Scheduled ingestion failed: {e}")

# Add background job if scheduler is not running
if not scheduler.running:
    # Run once at startup, then every X hours
    scheduler.add_job(background_ingest_job, "interval", hours=config.FETCH_INTERVAL_HOURS)
    scheduler.start()
    logger.info(f"Background scheduler started. Ingesting every {config.FETCH_INTERVAL_HOURS} hours.")

@app.route("/")
def index():
    """Main dashboard page rendering all intelligence reports."""
    # Read query params for filtering
    query = request.args.get("q", "").strip()
    severity = request.args.get("severity", "").strip()
    kev_only = request.args.get("kev", "") == "1"
    
    filters = {
        "query": query if query else None,
        "severity": severity if severity else None,
        "kev_status": True if kev_only else None,
        "limit": 100 # Show latest 100 entries on dashboard
    }
    
    # Query database
    vulns = database.get_vulnerabilities(filters)
    watchlist = database.get_watchlist()
    alerts = database.get_alerts(limit=10) # Show latest 10 alerts
    
    # Calculate statistics
    # Fetch all for global counts
    all_vulns = database.get_vulnerabilities({"limit": 5000})
    stats = {
        "total": len(all_vulns),
        "critical": sum(1 for v in all_vulns if v.get("severity") == "CRITICAL"),
        "high": sum(1 for v in all_vulns if v.get("severity") == "HIGH"),
        "kev": sum(1 for v in all_vulns if v.get("kev_status") == 1),
        "alerts": len(database.get_alerts(limit=1000))
    }
    
    return render_template(
        "index.html",
        vulns=vulns,
        watchlist=watchlist,
        alerts=alerts,
        stats=stats,
        filters={"q": query, "severity": severity, "kev": kev_only}
    )

@app.route("/watchlist/add", methods=["POST"])
def add_watchlist_item():
    """Add a term to the technology watchlist."""
    tech = request.form.get("tech", "").strip()
    if tech:
        success = database.add_watchlist(tech)
        if success:
            flash(f"Added '{tech.upper()}' to watchlist successfully!", "success")
        else:
            flash(f"'{tech.upper()}' is already in your watchlist.", "info")
    else:
        flash("Technology term cannot be empty.", "error")
    return redirect(url_for("index"))

@app.route("/watchlist/remove/<tech>", methods=["POST"])
def remove_watchlist_item(tech):
    """Remove a term from the technology watchlist."""
    removed = database.remove_watchlist(tech)
    if removed:
        flash(f"Removed '{tech.upper()}' from watchlist.", "success")
    else:
        flash(f"Failed to remove '{tech.upper()}' from watchlist.", "error")
    return redirect(url_for("index"))

@app.route("/fetch", methods=["POST"])
def manual_fetch():
    """Trigger manual feed ingestion from the web portal."""
    logger.info("Manual feed ingestion triggered via Web Dashboard.")
    try:
        stats = ingest_pipeline.run_ingest_pipeline(days=1)
        flash(
            f"Successfully updated intelligence! Fetched {stats['cisa_fetched']} KEV entries, "
            f"{stats['nvd_fetched']} NVD entries, and triggered {stats['alerts_logged']} new alerts.",
            "success"
        )
    except Exception as e:
        logger.error(f"Manual fetch failed: {e}")
        flash(f"Feed update failed: {e}", "error")
    return redirect(url_for("index"))

if __name__ == "__main__":
    database.init_db()
    # Run dashboard on standard port 8000
    app.run(host="0.0.0.0", port=8000, debug=True)
