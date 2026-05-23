import argparse
import sys
import os
import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

# Ensure python path includes project root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src import database, ingest_pipeline, reporting

console = Console()

def get_severity_style(severity):
    """Return styling for Rich based on severity."""
    sev = severity.upper()
    if sev == "CRITICAL":
        return "bold red"
    elif sev == "HIGH":
        return "bold orange3"
    elif sev == "MEDIUM":
        return "bold yellow"
    elif sev == "LOW":
        return "bold green"
    else:
        return "italic dim white"

def handle_fetch(args):
    """Ingest feeds with beautiful Rich progress spinners."""
    days = args.days
    console.print(Panel(f"[bold cyan]CVE Ingestion Pipeline[/bold cyan]\nFetching new vulnerability intelligence from NVD, CISA, and GitHub for the last [bold yellow]{days}[/bold yellow] day(s)...", border_style="cyan"))
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True
    ) as progress:
        progress.add_task(description="Querying external APIs and parsing feeds...", total=None)
        try:
            stats = ingest_pipeline.run_ingest_pipeline(days=days)
        except Exception as e:
            console.print(f"[bold red]Pipeline error occurred:[/bold red] {e}")
            return
            
    console.print("[bold green]✔ Ingestion process completed successfully![/bold green]\n")
    
    # Print statistics table
    table = Table(title="Ingestion Summary Statistics", title_style="bold magenta", border_style="dim")
    table.add_column("Feed Source", style="cyan")
    table.add_column("Items Processed", style="yellow", justify="right")
    
    table.add_row("CISA Known Exploited (KEV)", str(stats["cisa_fetched"]))
    table.add_row("NVD API v2", str(stats["nvd_fetched"]))
    table.add_row("GitHub Security Advisories", str(stats["github_fetched"]))
    table.add_row("[bold]Total Records Updated[/bold]", f"[bold green]{stats['total_processed']}[/bold green]")
    table.add_row("[bold]New Alerts Triggered[/bold]", f"[bold red]{stats['alerts_logged']}[/bold red]")
    
    console.print(table)

def handle_search(args):
    """Search stored CVE database and render standard-out tabular reports."""
    filters = {
        "query": args.query,
        "severity": args.severity,
        "kev_status": True if args.kev else None,
        "limit": args.limit
    }
    
    vulns = database.get_vulnerabilities(filters)
    
    if not vulns:
        console.print("[yellow]No vulnerabilities match your search query.[/yellow]")
        return
        
    table = Table(title=f"CVE Aggregator Search Results (Showing top {len(vulns)})", title_style="bold magenta", border_style="blue")
    table.add_column("CVE ID", style="cyan", no_wrap=True)
    table.add_column("Severity", justify="center")
    table.add_column("CVSS", justify="right", style="yellow")
    table.add_column("KEV?", justify="center")
    table.add_column("Vendor/Product", style="magenta")
    table.add_column("Date", style="green", no_wrap=True)
    table.add_column("Description", style="white", max_width=60)
    
    for v in vulns:
        cve_id = v.get("cve_id", "")
        severity = v.get("severity", "UNKNOWN")
        cvss = v.get("cvss_score")
        cvss_str = f"{cvss:.1f}" if cvss is not None else "N/A"
        kev = "[bold red]⚠️ YES[/bold red]" if v.get("kev_status") == 1 else "No"
        vendor = v.get("vendor", "unknown")
        product = v.get("product", "unknown")
        date_str = v.get("published_date", "")[:10]
        
        # Truncate description
        desc = v.get("description", "")
        if len(desc) > 100:
            desc = desc[:97] + "..."
            
        table.add_row(
            cve_id,
            f"[{get_severity_style(severity)}]{severity}[/]",
            cvss_str,
            kev,
            f"`{vendor}`/`{product}`",
            date_str,
            desc
        )
        
    console.print(table)

def handle_watchlist(args):
    """Manage technology watchlist CRUD operations."""
    action = args.action
    
    if action == "list":
        techs = database.get_watchlist()
        if not techs:
            console.print("[yellow]Your technology watchlist is currently empty.[/yellow]")
            return
        
        table = Table(title="Technology Watchlist", title_style="bold magenta", border_style="cyan")
        table.add_column("No.", style="dim", justify="right")
        table.add_column("Watched Technology", style="cyan bold")
        
        for idx, tech in enumerate(techs, 1):
            table.add_row(str(idx), tech.upper())
            
        console.print(table)
        
    elif action == "add":
        if not args.tech:
            console.print("[bold red]Error: Please specify the technology to add using --tech[/bold red]")
            return
        tech = args.tech.strip()
        success = database.add_watchlist(tech)
        if success:
            console.print(f"[bold green]✔ Added '{tech.upper()}' to technology watchlist.[/bold green]")
        else:
            console.print(f"[yellow]'{tech.upper()}' is already in your watchlist.[/yellow]")
            
    elif action == "remove":
        if not args.tech:
            console.print("[bold red]Error: Please specify the technology to remove using --tech[/bold red]")
            return
        tech = args.tech.strip()
        removed = database.remove_watchlist(tech)
        if removed:
            console.print(f"[bold green]✔ Removed '{tech.upper()}' from technology watchlist.[/bold green]")
        else:
            console.print(f"[bold red]Error: '{tech.upper()}' was not found in your watchlist.[/bold red]")

def handle_alerts(args):
    """Query watchlist notifications."""
    alerts = database.get_alerts(limit=args.limit)
    
    if not alerts:
        console.print("[bold green]No security alerts logged. You are currently secure![/bold green]")
        return
        
    table = Table(title=f"Vulnerability Alerts & Watchlist Detections (Last {len(alerts)})", title_style="bold red", border_style="red")
    table.add_column("CVE ID", style="cyan", no_wrap=True)
    table.add_column("Alert Reason / Type", style="bold red")
    table.add_column("CVSS", style="yellow", justify="right")
    table.add_column("Severity", justify="center")
    table.add_column("Matched At", style="green", no_wrap=True)
    table.add_column("Description Snippet", style="dim white", max_width=50)
    
    for a in alerts:
        cve_id = a.get("cve_id", "")
        alert_type = a.get("alert_type", "")
        cvss = a.get("cvss_score")
        cvss_str = f"{cvss:.1f}" if cvss is not None else "N/A"
        severity = a.get("severity", "UNKNOWN")
        created = a.get("created_at", "")[:19].replace("T", " ")
        
        desc = a.get("description", "")
        if len(desc) > 80:
            desc = desc[:77] + "..."
            
        table.add_row(
            cve_id,
            alert_type,
            cvss_str,
            f"[{get_severity_style(severity)}]{severity}[/]",
            created,
            desc
        )
        
    console.print(table)

def handle_report(args):
    """Generate professional intelligence exports."""
    filters = {
        "severity": args.severity,
        "kev_status": True if args.kev else None
    }
    
    vulns = database.get_vulnerabilities(filters)
    
    # Filter watchlisted technologies if requested
    if args.watchlist:
        watchlist = [t.lower() for t in database.get_watchlist()]
        filtered = []
        for v in vulns:
            desc = v.get("description", "").lower()
            vendor = v.get("vendor", "").lower()
            product = v.get("product", "").lower()
            if any(t in desc or t in vendor or t in product for t in watchlist):
                filtered.append(v)
        vulns = filtered
        
    # Date/Recency filtering
    if args.days:
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=args.days)
        filtered = []
        for v in vulns:
            pub_date_str = v.get("published_date", "")
            try:
                # Format: YYYY-MM-DDTHH:MM:SS
                pub_date = datetime.datetime.strptime(pub_date_str[:19], "%Y-%m-%dT%H:%M:%S")
                if pub_date >= cutoff:
                    filtered.append(v)
            except:
                continue
        vulns = filtered
        
    # Default outputs if not given
    output_path = args.output
    if not output_path:
        ext = "md" if args.format.lower() == "markdown" else args.format.lower()
        output_path = f"reports/cve_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext}"
        
    title = args.title or "Vulnerability Intelligence Report"
    
    try:
        saved_file = reporting.export_report(vulns, args.format, output_path, title)
        console.print(f"[bold green]✔ Report successfully exported to: [underline]{saved_file}[/underline][/bold green]")
    except Exception as e:
        console.print(f"[bold red]Failed to export report:[/bold red] {e}")

def main():
    parser = argparse.ArgumentParser(description="CVE Intelligence Aggregator CLI")
    subparsers = parser.add_subparsers(dest="command", help="Aggregator subcommands")
    
    # 1. Fetch
    fetch_parser = subparsers.add_parser("fetch", help="Ingest recent CVE vulnerability data")
    fetch_parser.add_argument("--days", type=int, default=1, help="Fetch CVEs modified in last X days")
    
    # 2. Search
    search_parser = subparsers.add_parser("search", help="Query local SQLite CVE records")
    search_parser.add_argument("-q", "--query", type=str, help="Search string matching vendor/product/description")
    search_parser.add_argument("-s", "--severity", type=str, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Filter by severity level")
    search_parser.add_argument("--kev", action="store_true", help="Only show CISA Known Exploited (KEV) listings")
    search_parser.add_argument("-l", "--limit", type=int, default=20, help="Max results to display")
    
    # 3. Watchlist
    watchlist_parser = subparsers.add_parser("watchlist", help="Manage technology watchlist")
    watchlist_sub = watchlist_parser.add_subparsers(dest="action", help="Watchlist actions")
    
    # watchlist list
    watchlist_sub.add_parser("list", help="List watched technologies")
    # watchlist add
    add_parser = watchlist_sub.add_parser("add", help="Add a technology to the watchlist")
    add_parser.add_argument("--tech", type=str, required=True, help="Technology name to watch (e.g. openssl)")
    # watchlist remove
    rem_parser = watchlist_sub.add_parser("remove", help="Remove a technology from the watchlist")
    rem_parser.add_argument("--tech", type=str, required=True, help="Technology name to remove")
    
    # 4. Alerts
    alerts_parser = subparsers.add_parser("alerts", help="List generated watchlist alerts")
    alerts_parser.add_argument("-l", "--limit", type=int, default=20, help="Max alerts to display")
    
    # 5. Report
    report_parser = subparsers.add_parser("report", help="Generate and export security intelligence reports")
    report_parser.add_argument("-f", "--format", choices=["markdown", "csv", "json"], default="markdown", help="Export file format")
    report_parser.add_argument("-o", "--output", type=str, help="Output file path (default: autosaved to reports/ directory)")
    report_parser.add_argument("-s", "--severity", type=str, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Filter by severity")
    report_parser.add_argument("--kev", action="store_true", help="Filter by KEV status")
    report_parser.add_argument("--days", type=int, help="Filter vulnerabilities published in the last X days")
    report_parser.add_argument("--watchlist", action="store_true", help="Only include watchlisted technologies")
    report_parser.add_argument("--title", type=str, help="Custom report title")
    
    args = parser.parse_args()
    
    # Initialize DB in case it hasn't been run
    database.init_db()
    
    if args.command == "fetch":
        handle_fetch(args)
    elif args.command == "search":
        handle_search(args)
    elif args.command == "watchlist":
        if not args.action:
            watchlist_parser.print_help()
        else:
            handle_watchlist(args)
    elif args.command == "alerts":
        handle_alerts(args)
    elif args.command == "report":
        handle_report(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
