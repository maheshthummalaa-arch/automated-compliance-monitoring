"""
Automated Compliance Monitoring
-------------------------------
A simple rule-based compliance monitor that scans business data
(transactions, users, access logs) against a set of policies, flags
violations by severity, computes a compliance score, and stores/export
the results.

Run:
    python compliance_monitor.py              # one scan, print report
    python compliance_monitor.py --watch 30   # re-scan every 30 seconds
    python compliance_monitor.py --history    # show past scans
"""

import csv
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta

DB_FILE = "compliance.db"
REPORT_FILE = "compliance_report.csv"

SEVERITY_WEIGHT = {"LOW": 1, "MEDIUM": 3, "HIGH": 5, "CRITICAL": 10}


# ------------------------------ Data model --------------------------------
@dataclass
class Violation:
    rule_id: str
    rule_name: str
    severity: str
    subject: str          # who / what is non-compliant
    details: str


# ------------------------------- Sample data ------------------------------
def load_data():
    """Replace this with real data sources (DB, API, CSV, logs)."""
    now = datetime.now()
    return {
        "users": [
            {"id": "u1", "name": "Alice",  "kyc_done": True,  "password_changed": now - timedelta(days=30)},
            {"id": "u2", "name": "Bob",    "kyc_done": False, "password_changed": now - timedelta(days=200)},
            {"id": "u3", "name": "Charlie","kyc_done": True,  "password_changed": now - timedelta(days=95)},
        ],
        "transactions": [
            {"id": "t1", "user": "u1", "amount": 2500,  "created_by": "u1", "approved_by": "u2", "time": now - timedelta(hours=5)},
            {"id": "t2", "user": "u2", "amount": 25000, "created_by": "u2", "approved_by": None, "time": now - timedelta(hours=4)},
            {"id": "t3", "user": "u3", "amount": 9000,  "created_by": "u3", "approved_by": "u3", "time": now - timedelta(hours=3)},
            {"id": "t4", "user": "u1", "amount": 2500,  "created_by": "u1", "approved_by": "u2", "time": now - timedelta(hours=5, minutes=-10)},
            {"id": "t5", "user": "u3", "amount": 15000, "created_by": "u3", "approved_by": "u1", "time": now - timedelta(hours=1)},
        ],
        "access_logs": [
            {"user": "u1", "system": "finance_db", "time": now.replace(hour=10, minute=15)},
            {"user": "u2", "system": "finance_db", "time": now.replace(hour=2, minute=40)},
            {"user": "u3", "system": "hr_system",  "time": now.replace(hour=23, minute=5)},
        ],
    }


# --------------------------------- Rules ----------------------------------
class Rule:
    rule_id = "R000"
    name = "Base rule"
    severity = "LOW"

    def check(self, data):
        raise NotImplementedError

    def violation(self, subject, details):
        return Violation(self.rule_id, self.name, self.severity, subject, details)


class LargeTransactionApproval(Rule):
    rule_id, name, severity = "R001", "Large transaction needs approval", "CRITICAL"
    LIMIT = 10000

    def check(self, data):
        return [
            self.violation(t["id"], f"Amount {t['amount']:,} exceeds {self.LIMIT:,} with no approver")
            for t in data["transactions"]
            if t["amount"] > self.LIMIT and not t["approved_by"]
        ]


class SegregationOfDuties(Rule):
    rule_id, name, severity = "R002", "Segregation of duties", "HIGH"

    def check(self, data):
        return [
            self.violation(t["id"], f"User {t['created_by']} created and approved the same transaction")
            for t in data["transactions"]
            if t["approved_by"] and t["approved_by"] == t["created_by"]
        ]


class KYCRequired(Rule):
    rule_id, name, severity = "R003", "KYC verification required", "HIGH"

    def check(self, data):
        return [
            self.violation(u["id"], f"{u['name']} has no completed KYC")
            for u in data["users"] if not u["kyc_done"]
        ]


class PasswordAge(Rule):
    rule_id, name, severity = "R004", "Password older than 90 days", "MEDIUM"
    MAX_DAYS = 90

    def check(self, data):
        out = []
        for u in data["users"]:
            age = (datetime.now() - u["password_changed"]).days
            if age > self.MAX_DAYS:
                out.append(self.violation(u["id"], f"{u['name']}'s password is {age} days old"))
        return out


class AfterHoursAccess(Rule):
    rule_id, name, severity = "R005", "After-hours access to sensitive system", "MEDIUM"
    SENSITIVE = {"finance_db", "hr_system"}
    START, END = 7, 20          # allowed hours: 07:00 - 20:00

    def check(self, data):
        return [
            self.violation(log["user"],
                           f"Accessed {log['system']} at {log['time']:%H:%M}")
            for log in data["access_logs"]
            if log["system"] in self.SENSITIVE
            and not (self.START <= log["time"].hour < self.END)
        ]


class DuplicatePayments(Rule):
    rule_id, name, severity = "R006", "Possible duplicate payment", "LOW"
    WINDOW = timedelta(hours=1)

    def check(self, data):
        out, tx = [], data["transactions"]
        for i, a in enumerate(tx):
            for b in tx[i + 1:]:
                if (a["user"] == b["user"] and a["amount"] == b["amount"]
                        and abs(a["time"] - b["time"]) <= self.WINDOW):
                    out.append(self.violation(f"{a['id']} & {b['id']}",
                                              f"Same user and amount ({a['amount']:,}) within 1 hour"))
        return out


RULES = [LargeTransactionApproval(), SegregationOfDuties(), KYCRequired(),
         PasswordAge(), AfterHoursAccess(), DuplicatePayments()]


# ------------------------------- Engine -----------------------------------
def run_scan(data, rules=RULES):
    violations = []
    for rule in rules:
        violations.extend(rule.check(data))
    return violations


def compliance_score(violations, data):
    """100 = fully compliant. Penalty grows with severity of findings."""
    checks = len(data["users"]) + len(data["transactions"]) + len(data["access_logs"])
    penalty = sum(SEVERITY_WEIGHT[v.severity] for v in violations)
    max_penalty = checks * SEVERITY_WEIGHT["HIGH"]
    return round(max(0.0, 100 - penalty / max_penalty * 100), 1)


# ------------------------------ Storage -----------------------------------
def init_db():
    with sqlite3.connect(DB_FILE) as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_time TEXT, total_violations INTEGER, score REAL);
            CREATE TABLE IF NOT EXISTS violations (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
                rule_id TEXT, rule_name TEXT, severity TEXT,
                subject TEXT, details TEXT);
        """)


def save_scan(violations, score):
    with sqlite3.connect(DB_FILE) as con:
        cur = con.execute(
            "INSERT INTO scans (run_time,total_violations,score) VALUES (?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), len(violations), score))
        scan_id = cur.lastrowid
        con.executemany(
            "INSERT INTO violations (scan_id,rule_id,rule_name,severity,subject,details) VALUES (?,?,?,?,?,?)",
            [(scan_id, v.rule_id, v.rule_name, v.severity, v.subject, v.details) for v in violations])
    return scan_id


def export_csv(violations, path=REPORT_FILE):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["rule_id", "rule_name", "severity", "subject", "details"])
        for v in violations:
            w.writerow([v.rule_id, v.rule_name, v.severity, v.subject, v.details])


def show_history():
    init_db()
    with sqlite3.connect(DB_FILE) as con:
        rows = con.execute("SELECT id, run_time, total_violations, score FROM scans ORDER BY id DESC").fetchall()
    if not rows:
        print("No scans recorded yet.")
        return
    print(f"{'Scan':<6}{'Run time':<22}{'Violations':>11}{'Score':>8}")
    for r in rows:
        print(f"{r[0]:<6}{r[1]:<22}{r[2]:>11}{r[3]:>8}")


# ------------------------------- Report -----------------------------------
def print_report(violations, score, scan_id):
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    print("\n" + "=" * 64)
    print(f" COMPLIANCE REPORT   scan #{scan_id}   {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * 64)
    print(f" Compliance score : {score}/100")
    print(f" Total violations : {len(violations)}")
    counts = {s: sum(v.severity == s for v in violations) for s in order}
    print(" By severity      : " + ", ".join(f"{s}={n}" for s, n in counts.items()))
    print("-" * 64)
    for v in sorted(violations, key=lambda v: order[v.severity]):
        print(f" [{v.severity:<8}] {v.rule_id} {v.rule_name}")
        print(f"             subject: {v.subject}")
        print(f"             {v.details}")
    if not violations:
        print(" No violations found. All checks passed.")
    print("=" * 64)


def scan_once():
    data = load_data()
    violations = run_scan(data)
    score = compliance_score(violations, data)
    scan_id = save_scan(violations, score)
    export_csv(violations)
    print_report(violations, score, scan_id)
    print(f" Saved to {DB_FILE} and {REPORT_FILE}")


if __name__ == "__main__":
    init_db()
    if "--history" in sys.argv:
        show_history()
    elif "--watch" in sys.argv:
        i = sys.argv.index("--watch")
        interval = int(sys.argv[i + 1]) if len(sys.argv) > i + 1 else 60
        print(f"Monitoring every {interval}s. Press Ctrl+C to stop.")
        try:
            while True:
                scan_once()
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
    else:
        scan_once()
