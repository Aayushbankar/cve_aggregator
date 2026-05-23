import sqlite3
import datetime
import json
from src import config

def get_db_connection():
    """Establish a connection to the SQLite database."""
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize the SQLite database schema and prepopulate watchlists."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Create vulnerabilities table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        cve_id TEXT PRIMARY KEY,
        description TEXT,
        cvss_score REAL,
        severity TEXT,
        kev_status INTEGER DEFAULT 0,
        exploit_status INTEGER DEFAULT 0,
        vendor TEXT,
        product TEXT,
        published_date TEXT,
        references_list TEXT
    )
    """)

    # Create watchlists table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS watchlists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        technology_name TEXT UNIQUE NOT NULL
    )
    """)

    # Create alerts table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT NOT NULL,
        alert_type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (cve_id) REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE
    )
    """)

    # Prepopulate default watchlist technologies if not already present
    for tech in config.DEFAULT_WATCHLIST:
        cursor.execute("""
        INSERT OR IGNORE INTO watchlists (technology_name)
        VALUES (?)
        """, (tech.lower(),))

    conn.commit()
    conn.close()

def save_vulnerability(vuln):
    """
    Saves a normalized vulnerability dict to the database.
    Updates existing records if we fetch more enriched metadata later.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Store references as a JSON string or blank
    refs = json.dumps(vuln.get("references", []))
    
    cursor.execute("""
    INSERT INTO vulnerabilities (
        cve_id, description, cvss_score, severity, 
        kev_status, exploit_status, vendor, product, 
        published_date, references_list
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(cve_id) DO UPDATE SET
        description = COALESCE(excluded.description, vulnerabilities.description),
        cvss_score = COALESCE(excluded.cvss_score, vulnerabilities.cvss_score),
        severity = COALESCE(excluded.severity, vulnerabilities.severity),
        kev_status = MAX(vulnerabilities.kev_status, excluded.kev_status),
        exploit_status = MAX(vulnerabilities.exploit_status, excluded.exploit_status),
        vendor = COALESCE(excluded.vendor, vulnerabilities.vendor),
        product = COALESCE(excluded.product, vulnerabilities.product),
        published_date = COALESCE(excluded.published_date, vulnerabilities.published_date),
        references_list = COALESCE(excluded.references_list, vulnerabilities.references_list)
    """, (
        vuln["cve_id"],
        vuln.get("description", ""),
        vuln.get("cvss_score"),
        vuln.get("severity", "UNKNOWN"),
        1 if vuln.get("kev_status") else 0,
        1 if vuln.get("exploit_status") else 0,
        vuln.get("vendor", "unknown"),
        vuln.get("product", "unknown"),
        vuln.get("published_date", ""),
        refs
    ))
    
    conn.commit()
    conn.close()

def add_watchlist(technology):
    """Add a technology to the user watchlist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO watchlists (technology_name) VALUES (?)", (technology.lower().strip(),))
        conn.commit()
        success = True
    except sqlite3.IntegrityError:
        success = False
    finally:
        conn.close()
    return success

def remove_watchlist(technology):
    """Remove a technology from the user watchlist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM watchlists WHERE technology_name = ?", (technology.lower().strip(),))
    rows_deleted = cursor.rowcount
    conn.commit()
    conn.close()
    return rows_deleted > 0

def get_watchlist():
    """Retrieve all technologies in the watchlist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT technology_name FROM watchlists ORDER BY technology_name ASC")
    rows = cursor.fetchall()
    conn.close()
    return [row["technology_name"] for row in rows]

def add_alert(cve_id, alert_type):
    """Log an alert for a specific CVE if it doesn't already exist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Avoid duplicate alert records of the same type for the same CVE
    cursor.execute("""
    SELECT id FROM alerts WHERE cve_id = ? AND alert_type = ?
    """, (cve_id, alert_type))
    
    if not cursor.fetchone():
        now = datetime.datetime.utcnow().isoformat()
        cursor.execute("""
        INSERT INTO alerts (cve_id, alert_type, created_at)
        VALUES (?, ?, ?)
        """, (cve_id, alert_type, now))
        conn.commit()
        conn.close()
        return True
    
    conn.close()
    return False

def get_alerts(limit=100):
    """Get active vulnerability alerts."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    SELECT a.id, a.cve_id, a.alert_type, a.created_at, v.severity, v.cvss_score, v.description
    FROM alerts a
    JOIN vulnerabilities v ON a.cve_id = v.cve_id
    ORDER BY a.created_at DESC
    LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_vulnerabilities(filters=None):
    """Retrieve vulnerabilities from the database with flexible filtering."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT * FROM vulnerabilities WHERE 1=1"
    params = []
    
    if filters:
        if filters.get("cve_id"):
            query += " AND cve_id LIKE ?"
            params.append(f"%{filters['cve_id']}%")
        
        if filters.get("severity"):
            query += " AND severity = ?"
            params.append(filters["severity"].upper())
            
        if filters.get("kev_status") is not None:
            query += " AND kev_status = ?"
            params.append(1 if filters["kev_status"] else 0)
            
        if filters.get("exploit_status") is not None:
            query += " AND exploit_status = ?"
            params.append(1 if filters["exploit_status"] else 0)
            
        if filters.get("vendor"):
            query += " AND vendor LIKE ?"
            params.append(f"%{filters['vendor']}%")
            
        if filters.get("product"):
            query += " AND product LIKE ?"
            params.append(f"%{filters['product']}%")
            
        if filters.get("query"):
            query += " AND (description LIKE ? OR cve_id LIKE ? OR vendor LIKE ? OR product LIKE ?)"
            q = f"%{filters['query']}%"
            params.extend([q, q, q, q])
            
    query += " ORDER BY published_date DESC, cvss_score DESC"
    
    if filters and filters.get("limit"):
        query += " LIMIT ?"
        params.append(filters["limit"])
        
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    
    result = []
    for row in rows:
        d = dict(row)
        try:
            d["references"] = json.loads(d["references_list"]) if d.get("references_list") else []
        except:
            d["references"] = []
        result.append(d)
        
    return result
