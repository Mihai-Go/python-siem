"""
Python SIEM
===========
A lightweight Security Information and Event Management tool.
Parses logs, runs detection rules, stores alerts in MySQL, and
optionally cross-references against your IOC database.

Works standalone — MySQL is optional but recommended.

Commands:
    python3 siem.py setup                          # create database tables
    python3 siem.py ingest --log auth.log          # parse and run rules on a log file
    python3 siem.py ingest --log access.log        # apache/nginx log
    python3 siem.py ingest --dir /var/log          # ingest a whole directory
    python3 siem.py alerts                         # show recent alerts
    python3 siem.py alerts --severity high         # filter by severity
    python3 siem.py dashboard                      # terminal overview
    python3 siem.py export --output alerts.csv     # export alerts to CSV
    python3 siem.py rules                          # list all active detection rules
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# MySQL is optional — SIEM works without it, just prints to terminal
try:
    import mysql.connector
    from mysql.connector import Error
    MYSQL_AVAILABLE = True
except ImportError:
    MYSQL_AVAILABLE = False

# ── Config ─────────────────────────────────────────────────────────────────────

DB_CONFIG = {
    "host":     "localhost",
    "user":     "root",
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": "siem",
}

IOC_DB_NAME = "ioc_database"  # your existing IOC database

# Thresholds for detection rules
BRUTE_FORCE_THRESHOLD   = 5    # failed logins from same IP within window
BRUTE_FORCE_WINDOW      = 60   # seconds
PORT_SCAN_THRESHOLD     = 10   # unique ports hit by same IP
WEB_SCAN_THRESHOLD      = 20   # 404s from same IP within window
WEB_SCAN_WINDOW         = 60   # seconds

# ── Database ───────────────────────────────────────────────────────────────────

def get_connection(database=None):
    """Get a MySQL connection. Returns None if MySQL is unavailable."""
    if not MYSQL_AVAILABLE:
        return None
    try:
        cfg = dict(DB_CONFIG)
        if database:
            cfg["database"] = database
        return mysql.connector.connect(**cfg)
    except Exception:
        return None


def cmd_setup():
    """Create the siem database and alerts table."""
    if not MYSQL_AVAILABLE:
        print("[!] mysql-connector-python not installed.")
        print("    pip3 install mysql-connector-python")
        print("    Running in print-only mode is still supported without setup.")
        return

    try:
        conn = mysql.connector.connect(
            host=DB_CONFIG["host"],
            user=DB_CONFIG["user"],
            password=DB_CONFIG["password"],
        )
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']}")
        cursor.execute(f"USE {DB_CONFIG['database']}")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INT AUTO_INCREMENT PRIMARY KEY,
                timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP,
                severity    ENUM('low','medium','high','critical') NOT NULL,
                rule        VARCHAR(128) NOT NULL,
                source_ip   VARCHAR(64),
                log_source  VARCHAR(128),
                raw_log     TEXT,
                details     TEXT,
                status      ENUM('new','reviewed','false_positive') DEFAULT 'new'
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id          INT AUTO_INCREMENT PRIMARY KEY,
                timestamp   DATETIME,
                log_source  VARCHAR(128),
                source_ip   VARCHAR(64),
                event_type  VARCHAR(64),
                raw_log     TEXT,
                ingested_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()
        cursor.close()
        conn.close()
        print("[+] SIEM database and tables created.")
        print("    Run: python3 siem.py ingest --log /path/to/logfile")

    except Exception as e:
        print(f"[!] Setup failed: {e}")
        sys.exit(1)


# ── Log Parsers ────────────────────────────────────────────────────────────────

# Each parser returns a list of event dicts:
# { timestamp, log_source, source_ip, event_type, details, raw_log }

def parse_ssh_auth(filepath):
    """Parse SSH auth logs (Linux /var/log/auth.log or macOS)."""
    events = []
    patterns = {
        "ssh_failed_login":  re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)"),
        "ssh_success_login": re.compile(r"Accepted (?:password|publickey) for (\S+) from ([\d.]+)"),
        "ssh_invalid_user":  re.compile(r"Invalid user (\S+) from ([\d.]+)"),
        "ssh_disconnect":    re.compile(r"Disconnected from (?:invalid user )?(\S+) ([\d.]+)"),
    }
    # Common syslog timestamp formats
    ts_pattern = re.compile(
        r"(\w+\s+\d+\s+\d+:\d+:\d+)|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    )

    try:
        with open(filepath, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                for event_type, pattern in patterns.items():
                    match = pattern.search(line)
                    if match:
                        ts_match = ts_pattern.search(line)
                        ts = ts_match.group(0) if ts_match else str(datetime.now())
                        ip = match.group(2) if len(match.groups()) >= 2 else ""
                        user = match.group(1)
                        events.append({
                            "timestamp":  ts,
                            "log_source": filepath,
                            "source_ip":  ip,
                            "event_type": event_type,
                            "details":    json.dumps({"user": user, "ip": ip}),
                            "raw_log":    line,
                        })
                        break
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
    return events


def parse_web_log(filepath):
    """Parse Apache/Nginx combined access logs."""
    events = []
    # Combined log format: IP - - [timestamp] "METHOD /path HTTP/1.1" status size
    pattern = re.compile(
        r'([\d.]+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\d+|-)'
    )
    try:
        with open(filepath, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                match = pattern.match(line)
                if match:
                    ip, ts, method, path, status, size = match.groups()
                    event_type = "web_request"
                    if status == "404":
                        event_type = "web_404"
                    elif status.startswith("5"):
                        event_type = "web_server_error"
                    elif method in ("PUT", "DELETE", "PATCH"):
                        event_type = "web_mutating_request"
                    events.append({
                        "timestamp":  ts,
                        "log_source": filepath,
                        "source_ip":  ip,
                        "event_type": event_type,
                        "details":    json.dumps({"method": method, "path": path, "status": status}),
                        "raw_log":    line,
                    })
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
    return events


def parse_firewall_log(filepath):
    """Parse basic firewall/iptables logs."""
    events = []
    pattern = re.compile(
        r"SRC=([\d.]+).*DST=([\d.]+).*PROTO=(\S+)(?:.*DPT=(\d+))?"
    )
    ts_pattern = re.compile(r"(\w+\s+\d+\s+\d+:\d+:\d+)")
    try:
        with open(filepath, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                match = pattern.search(line)
                if match:
                    src, dst, proto, dpt = match.groups()
                    ts_match = ts_pattern.search(line)
                    ts = ts_match.group(0) if ts_match else str(datetime.now())
                    events.append({
                        "timestamp":  ts,
                        "log_source": filepath,
                        "source_ip":  src,
                        "event_type": "firewall_block",
                        "details":    json.dumps({"src": src, "dst": dst, "proto": proto, "dport": dpt}),
                        "raw_log":    line,
                    })
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
    return events


def parse_windows_event_log(filepath):
    """Parse exported Windows event logs (plain text/CSV export format)."""
    events = []
    # Looks for Event ID patterns in text exports
    evtid_pattern = re.compile(r"EventID[:\s]+(\d+)")
    ip_pattern    = re.compile(r"Source Network Address[:\s]+([\d.]+)")
    user_pattern  = re.compile(r"Account Name[:\s]+(\S+)")

    event_id_map = {
        "4625": "win_failed_login",
        "4624": "win_successful_login",
        "4720": "win_user_created",
        "4726": "win_user_deleted",
        "7045": "win_service_installed",
        "4688": "win_process_created",
    }

    try:
        with open(filepath, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                evtid_match = evtid_pattern.search(line)
                if evtid_match:
                    evtid = evtid_match.group(1)
                    event_type = event_id_map.get(evtid, f"win_event_{evtid}")
                    ip_match   = ip_pattern.search(line)
                    user_match = user_pattern.search(line)
                    ip   = ip_match.group(1)   if ip_match   else ""
                    user = user_match.group(1) if user_match else ""
                    events.append({
                        "timestamp":  str(datetime.now()),
                        "log_source": filepath,
                        "source_ip":  ip,
                        "event_type": event_type,
                        "details":    json.dumps({"event_id": evtid, "user": user, "ip": ip}),
                        "raw_log":    line,
                    })
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
    return events


def detect_log_type(filepath):
    """Sniff the first few lines to auto-detect log format."""
    try:
        with open(filepath, "r", errors="replace") as f:
            sample = "".join(f.readline() for _ in range(5))
    except Exception:
        return "unknown"

    if re.search(r'(Failed password|Accepted password|Invalid user|sshd)', sample):
        return "ssh"
    if re.search(r'"(GET|POST|PUT|DELETE|HEAD)', sample):
        return "web"
    if re.search(r'SRC=[\d.]+ DST=[\d.]+', sample):
        return "firewall"
    if re.search(r'EventID', sample, re.IGNORECASE):
        return "windows"
    return "unknown"


def parse_log(filepath):
    """Auto-detect and parse a log file."""
    log_type = detect_log_type(filepath)
    parsers = {
        "ssh":      parse_ssh_auth,
        "web":      parse_web_log,
        "firewall": parse_firewall_log,
        "windows":  parse_windows_event_log,
    }
    if log_type == "unknown":
        print(f"[!] Could not detect log format for: {filepath}")
        print("    Supported: SSH auth, Apache/Nginx, iptables firewall, Windows event logs")
        return []
    print(f"[*] Detected log type: {log_type}  ({filepath})")
    return parsers[log_type](filepath)


# ── Detection Rules ────────────────────────────────────────────────────────────

def run_rules(events):
    """
    Run all detection rules against a batch of events.
    Returns a list of alert dicts.
    """
    alerts = []

    # Group events by IP for windowed analysis
    by_ip = defaultdict(list)
    for e in events:
        if e["source_ip"]:
            by_ip[e["source_ip"]].append(e)

    # ── Rule 1: SSH Brute Force ────────────────────────────────────────────────
    for ip, evts in by_ip.items():
        failed = [e for e in evts if e["event_type"] == "ssh_failed_login"]
        if len(failed) >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "severity":   "high",
                "rule":       "SSH Brute Force",
                "source_ip":  ip,
                "log_source": failed[0]["log_source"],
                "raw_log":    failed[0]["raw_log"],
                "details":    f"{len(failed)} failed SSH login attempts from {ip}",
            })

    # ── Rule 2: SSH Login Outside Business Hours ───────────────────────────────
    for e in events:
        if e["event_type"] == "ssh_success_login":
            try:
                ts_str = e["timestamp"]
                # Try to extract hour from common formats
                hour_match = re.search(r'(\d{2}):\d{2}:\d{2}', ts_str)
                if hour_match:
                    hour = int(hour_match.group(1))
                    if hour < 7 or hour > 22:
                        alerts.append({
                            "severity":   "medium",
                            "rule":       "SSH Login Outside Business Hours",
                            "source_ip":  e["source_ip"],
                            "log_source": e["log_source"],
                            "raw_log":    e["raw_log"],
                            "details":    f"Successful SSH login at hour {hour:02d}:xx from {e['source_ip']}",
                        })
            except Exception:
                pass

    # ── Rule 3: Web Scanner / 404 Flood ───────────────────────────────────────
    for ip, evts in by_ip.items():
        not_found = [e for e in evts if e["event_type"] == "web_404"]
        if len(not_found) >= WEB_SCAN_THRESHOLD:
            alerts.append({
                "severity":   "medium",
                "rule":       "Web Scanner / 404 Flood",
                "source_ip":  ip,
                "log_source": not_found[0]["log_source"],
                "raw_log":    not_found[0]["raw_log"],
                "details":    f"{len(not_found)} HTTP 404 responses to {ip} — possible directory scan",
            })

    # ── Rule 4: Port Scan Detection ───────────────────────────────────────────
    for ip, evts in by_ip.items():
        fw_events = [e for e in evts if e["event_type"] == "firewall_block"]
        ports_hit = set()
        for e in fw_events:
            try:
                d = json.loads(e["details"])
                if d.get("dport"):
                    ports_hit.add(d["dport"])
            except Exception:
                pass
        if len(ports_hit) >= PORT_SCAN_THRESHOLD:
            alerts.append({
                "severity":   "high",
                "rule":       "Port Scan Detected",
                "source_ip":  ip,
                "log_source": fw_events[0]["log_source"],
                "raw_log":    fw_events[0]["raw_log"],
                "details":    f"{ip} hit {len(ports_hit)} unique ports: {sorted(ports_hit)[:10]}...",
            })

    # ── Rule 5: Windows — New User Created ────────────────────────────────────
    for e in events:
        if e["event_type"] == "win_user_created":
            alerts.append({
                "severity":   "high",
                "rule":       "Windows New User Created",
                "source_ip":  e["source_ip"],
                "log_source": e["log_source"],
                "raw_log":    e["raw_log"],
                "details":    f"New Windows user account created. Details: {e['details']}",
            })

    # ── Rule 6: Windows — New Service Installed ───────────────────────────────
    for e in events:
        if e["event_type"] == "win_service_installed":
            alerts.append({
                "severity":   "critical",
                "rule":       "Windows New Service Installed",
                "source_ip":  e["source_ip"],
                "log_source": e["log_source"],
                "raw_log":    e["raw_log"],
                "details":    f"New Windows service installed (Event 7045). Details: {e['details']}",
            })

    # ── Rule 7: Windows — Repeated Failed Logins ──────────────────────────────
    for ip, evts in by_ip.items():
        win_fails = [e for e in evts if e["event_type"] == "win_failed_login"]
        if len(win_fails) >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "severity":   "high",
                "rule":       "Windows Brute Force (Event 4625)",
                "source_ip":  ip,
                "log_source": win_fails[0]["log_source"],
                "raw_log":    win_fails[0]["raw_log"],
                "details":    f"{len(win_fails)} failed Windows logins from {ip}",
            })

    # ── Rule 8: Private IP Appearing in Web Logs ──────────────────────────────
    for e in events:
        if e["event_type"] in ("web_request", "web_404") and e["source_ip"]:
            try:
                ip_obj = ipaddress.ip_address(e["source_ip"])
                if ip_obj.is_private:
                    alerts.append({
                        "severity":   "low",
                        "rule":       "Internal IP in Web Log",
                        "source_ip":  e["source_ip"],
                        "log_source": e["log_source"],
                        "raw_log":    e["raw_log"],
                        "details":    f"Private IP {e['source_ip']} appearing in web access log",
                    })
                    break  # one alert per file is enough for this rule
            except Exception:
                pass

    return alerts


# ── IOC Cross-Reference ────────────────────────────────────────────────────────

def check_ioc_database(events):
    """
    Cross-reference source IPs from events against the IOC database.
    Returns additional alerts for any matches found.
    """
    alerts = []
    conn = get_connection(database=IOC_DB_NAME)
    if not conn:
        return alerts  # IOC DB not available, skip silently

    try:
        cursor = conn.cursor(dictionary=True)
        unique_ips = set(e["source_ip"] for e in events if e["source_ip"])

        for ip in unique_ips:
            cursor.execute(
                "SELECT * FROM iocs WHERE ioc = %s AND status = 'active'",
                (ip,)
            )
            row = cursor.fetchone()
            if row:
                # Find the first event with this IP for context
                matching_event = next((e for e in events if e["source_ip"] == ip), {})
                alerts.append({
                    "severity":   "critical",
                    "rule":       "IOC Database Match",
                    "source_ip":  ip,
                    "log_source": matching_event.get("log_source", ""),
                    "raw_log":    matching_event.get("raw_log", ""),
                    "details":    (
                        f"IP {ip} matched IOC database entry. "
                        f"Tags: {row.get('tags','')}  "
                        f"Confidence: {row.get('confidence','')}  "
                        f"Source: {row.get('source','')}"
                    ),
                })

        cursor.close()
        conn.close()
        if alerts:
            print(f"[!] {len(alerts)} IOC database match(es) found!")

    except Exception as e:
        pass  # IOC DB query failed, continue without it

    return alerts


# ── Store to DB ────────────────────────────────────────────────────────────────

def store_events(events):
    """Write parsed events to MySQL."""
    conn = get_connection()
    if not conn:
        return
    try:
        cursor = conn.cursor()
        query = """
            INSERT INTO events (timestamp, log_source, source_ip, event_type, raw_log)
            VALUES (%s, %s, %s, %s, %s)
        """
        for e in events:
            cursor.execute(query, (
                e.get("timestamp", datetime.now()),
                e.get("log_source", ""),
                e.get("source_ip", ""),
                e.get("event_type", ""),
                e.get("raw_log", "")[:2000],
            ))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        pass


def store_alerts(alerts):
    """Write generated alerts to MySQL."""
    conn = get_connection()
    if not conn:
        return 0
    saved = 0
    try:
        cursor = conn.cursor()
        query = """
            INSERT INTO alerts (severity, rule, source_ip, log_source, raw_log, details)
            VALUES (%s, %s, %s, %s, %s, %s)
        """
        for a in alerts:
            cursor.execute(query, (
                a["severity"],
                a["rule"],
                a.get("source_ip", ""),
                a.get("log_source", ""),
                a.get("raw_log", "")[:2000],
                a.get("details", ""),
            ))
            saved += 1
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[!] Could not save alerts to DB: {e}")
    return saved


# ── Ingest Command ─────────────────────────────────────────────────────────────

def cmd_ingest(args):
    """Parse a log file or directory, run rules, store results."""
    files = []

    if args.log:
        files = [args.log]
    elif args.dir:
        import glob
        for ext in ("*.log", "*.txt", "*.evtx"):
            files.extend(glob.glob(os.path.join(args.dir, ext)))
        if not files:
            print(f"[!] No log files found in: {args.dir}")
            return

    all_alerts = []

    for filepath in files:
        print(f"\n[*] Ingesting: {filepath}")
        events = parse_log(filepath)
        if not events:
            print(f"    No events parsed.")
            continue

        print(f"    Parsed {len(events)} events")
        store_events(events)

        # Run detection rules
        alerts = run_rules(events)

        # Cross-reference against IOC database
        ioc_alerts = check_ioc_database(events)
        alerts.extend(ioc_alerts)

        if alerts:
            print(f"    {len(alerts)} alert(s) generated:")
            for a in alerts:
                sev = a['severity'].upper()
                print(f"      [{sev}] {a['rule']} — {a['details'][:80]}")
        else:
            print(f"    No alerts triggered.")

        all_alerts.extend(alerts)

    if all_alerts:
        saved = store_alerts(all_alerts)
        if saved:
            print(f"\n[+] {saved} alert(s) saved to database.")
        else:
            print(f"\n[+] {len(all_alerts)} alert(s) generated (no database — run setup to persist).")
    else:
        print("\n[+] Ingestion complete. No alerts.")


# ── Show Alerts ────────────────────────────────────────────────────────────────

def cmd_alerts(args):
    """Display stored alerts from the database."""
    conn = get_connection()
    if not conn:
        print("[!] No database connection. Run setup first.")
        return

    cursor = conn.cursor(dictionary=True)
    conditions, values = [], []

    if args.severity:
        conditions.append("severity = %s")
        values.append(args.severity)
    if args.status:
        conditions.append("status = %s")
        values.append(args.status)
    if args.rule:
        conditions.append("rule LIKE %s")
        values.append(f"%{args.rule}%")

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    cursor.execute(
        f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT 50",
        values
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    if not rows:
        print("[-] No alerts found.")
        return

    print(f"\n{'='*65}")
    print(f"  {len(rows)} ALERT(S)")
    print(f"{'='*65}")
    for row in rows:
        sev = row['severity'].upper()
        print(f"\n  ID       : {row['id']}")
        print(f"  Time     : {row['timestamp']}")
        print(f"  Severity : {sev}")
        print(f"  Rule     : {row['rule']}")
        print(f"  Source IP: {row['source_ip']}")
        print(f"  Details  : {row['details']}")
        print(f"  Status   : {row['status']}")
        print(f"  {'-'*55}")


# ── Dashboard ──────────────────────────────────────────────────────────────────

def cmd_dashboard():
    """Print a terminal overview of the SIEM state."""
    conn = get_connection()
    if not conn:
        print("[!] No database connection. Run setup first.")
        return

    cursor = conn.cursor()

    # Total alerts
    cursor.execute("SELECT COUNT(*) FROM alerts")
    total = cursor.fetchone()[0]

    # By severity
    cursor.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
    by_sev = cursor.fetchall()

    # By status
    cursor.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status")
    by_status = cursor.fetchall()

    # Top 5 source IPs
    cursor.execute("""
        SELECT source_ip, COUNT(*) as cnt
        FROM alerts WHERE source_ip != ''
        GROUP BY source_ip ORDER BY cnt DESC LIMIT 5
    """)
    top_ips = cursor.fetchall()

    # Top triggered rules
    cursor.execute("""
        SELECT rule, COUNT(*) as cnt
        FROM alerts GROUP BY rule ORDER BY cnt DESC LIMIT 5
    """)
    top_rules = cursor.fetchall()

    # Recent critical/high
    cursor.execute("""
        SELECT timestamp, rule, source_ip FROM alerts
        WHERE severity IN ('critical','high')
        ORDER BY timestamp DESC LIMIT 5
    """)
    recent_high = cursor.fetchall()

    cursor.close()
    conn.close()

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"\n{'='*55}")
    print(f"  SIEM DASHBOARD  —  {now}")
    print(f"{'='*55}")
    print(f"  Total Alerts : {total}")
    print()

    print("  By Severity:")
    for sev, count in by_sev:
        bar = "#" * min(count, 30)
        print(f"    {sev:<10} {count:>4}  {bar}")

    print()
    print("  By Status:")
    for status, count in by_status:
        print(f"    {status:<18} {count}")

    print()
    print("  Top Source IPs:")
    for ip, count in top_ips:
        print(f"    {ip:<20} {count} alerts")

    print()
    print("  Top Triggered Rules:")
    for rule, count in top_rules:
        print(f"    {rule:<40} {count}")

    print()
    print("  Recent High/Critical Alerts:")
    for ts, rule, ip in recent_high:
        print(f"    {ts}  {rule:<35}  {ip}")

    print(f"{'='*55}\n")


# ── Export ─────────────────────────────────────────────────────────────────────

def cmd_export(args):
    """Export all alerts to CSV."""
    conn = get_connection()
    if not conn:
        print("[!] No database connection.")
        return

    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    if not rows:
        print("[-] No alerts to export.")
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = args.output or f"siem_alerts_{timestamp}.csv"

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"[+] Exported {len(rows)} alerts to: {filename}")


# ── List Rules ─────────────────────────────────────────────────────────────────

def cmd_rules():
    """Print all active detection rules."""
    rules = [
        ("high",     "SSH Brute Force",                    f">{BRUTE_FORCE_THRESHOLD} failed SSH logins from same IP"),
        ("medium",   "SSH Login Outside Business Hours",   "Successful SSH login before 07:00 or after 22:00"),
        ("medium",   "Web Scanner / 404 Flood",            f">{WEB_SCAN_THRESHOLD} HTTP 404s from same IP"),
        ("high",     "Port Scan Detected",                 f">{PORT_SCAN_THRESHOLD} unique ports hit by same IP in firewall logs"),
        ("high",     "Windows New User Created",           "Event ID 4720 — new account created"),
        ("critical", "Windows New Service Installed",      "Event ID 7045 — new service installed"),
        ("high",     "Windows Brute Force",                f">{BRUTE_FORCE_THRESHOLD} Event 4625 failed logins from same IP"),
        ("low",      "Internal IP in Web Log",             "Private RFC1918 IP appearing in web access log"),
        ("critical", "IOC Database Match",                 "Source IP matched active entry in IOC database"),
    ]

    print(f"\n{'='*65}")
    print(f"  ACTIVE DETECTION RULES ({len(rules)})")
    print(f"{'='*65}")
    for sev, name, desc in rules:
        print(f"\n  Rule     : {name}")
        print(f"  Severity : {sev.upper()}")
        print(f"  Logic    : {desc}")
    print(f"\n{'='*65}\n")


# ── Entry Point ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Python SIEM — log ingestion, detection, and alerting"
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("setup",     help="Create SIEM database and tables")
    subparsers.add_parser("dashboard", help="Show terminal dashboard")
    subparsers.add_parser("rules",     help="List all detection rules")

    p_ingest = subparsers.add_parser("ingest", help="Ingest and analyze a log file")
    p_ingest.add_argument("--log", help="Path to a single log file")
    p_ingest.add_argument("--dir", help="Path to a directory of log files")

    p_alerts = subparsers.add_parser("alerts", help="Show stored alerts")
    p_alerts.add_argument("--severity", choices=["low","medium","high","critical"])
    p_alerts.add_argument("--status",   choices=["new","reviewed","false_positive"])
    p_alerts.add_argument("--rule",     help="Filter by rule name (partial match)")

    p_export = subparsers.add_parser("export", help="Export alerts to CSV")
    p_export.add_argument("--output", default="")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    dispatch = {
        "setup":     cmd_setup,
        "ingest":    lambda: cmd_ingest(args),
        "alerts":    lambda: cmd_alerts(args),
        "dashboard": cmd_dashboard,
        "export":    lambda: cmd_export(args),
        "rules":     cmd_rules,
    }
    dispatch[args.command]()


if __name__ == "__main__":
    main()
