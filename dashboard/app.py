"""SOC dashboard. Run from the project root: python -m dashboard.app"""

import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import csv
import io
from email.utils import getaddresses, parseaddr

from functools import lru_cache
from src.threat_intel import enrich_indicator
from src.threat_intel_database import database_connection

from flask import Flask, abort, redirect, render_template, session
from flask import request as flask_request

request = flask_request

from main import run_pipeline
from src.report_generator import generate_html_report

from datetime import datetime, timezone

import ipaddress
from src.threat_intel_database import add_allowlist_entry, remove_allowlist_entry
from src.threat_feed_parser import normalize_feed_domain, normalize_feed_url
import os
from dashboard.auth import init_auth


ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "output" / "cases"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.jinja_env.filters["defang"] = lambda v: str(v).replace("http", "hxxp").replace(".", "[.]")


init_auth(app, CASES)


STATUSES = ("new", "in progress", "escalated", "resolved")
# Names used by cases saved before these statuses existed.
OLD_STATUSES = {"open": "new", "investigating": "in progress", "closed": "resolved"}
VERDICTS = ("undetermined", "true positive", "false positive")


def load_case(path: Path) -> dict:
    """Read a case and merge the analyst's review, stored beside it."""
    case = json.loads(path.read_text(encoding="utf-8"))
    review = {"verdict": "undetermined", "notes": []}
    review_path = path.with_name("analyst.json")
    if review_path.is_file():
        try:
            review.update(json.loads(review_path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            app.logger.warning("Unreadable analyst review: %s", review_path)
    status = review.get("status", case["case"]["status"])
    case["case"]["status"] = OLD_STATUSES.get(status, status)
    case["analyst"] = review
    return case


def load_cases() -> list:
    """Read every stored case, newest first. Unreadable files are skipped."""
    cases = []
    for path in CASES.glob("*/case.json"):
        try:
            cases.append(load_case(path))
        except (OSError, ValueError):
            app.logger.warning("Skipped unreadable case: %s", path)
    return sorted(cases, key=lambda c: c["case"]["created_at"], reverse=True)


PARENT_TECHNIQUES = {
    "T1566": "Phishing",
    "T1598": "Phishing for Information",
    "T1684": "Social Engineering",
    "T1036": "Masquerading",
    "T1583": "Acquire Infrastructure",
}


def timeline(cases: list) -> list:
    """Return (day, severity counts, total) for the latest 14 days with cases."""
    days = {}
    for case in cases:
        day = case["case"]["created_at"][:10]
        days.setdefault(day, Counter())[case["assessment"]["severity"]] += 1
    return [(day, days[day]) for day in sorted(days)]


def statistics(cases: list) -> dict:
    severity, layers, rules, auth, content, mitre = (Counter() for _ in range(6))
    urls, blocked, allowed = [], 0, 0

    for case in cases:
        severity[case["assessment"]["severity"]] += 1
        for finding in case["findings"]:
            layers[finding["category"]] += 1
            rules[f'{finding["rule_id"]} {finding["title"]}'] += 1
        analysis = case.get("analysis") or {}
        for name, result in ((analysis.get("header") or {}).get("authentication") or {}).items():
            if result.get("status") == "fail":
                auth[name.upper()] += 1
        for name, result in ((analysis.get("content") or {}).get("text") or {}).items():
            if isinstance(result, dict) and result.get("detected"):
                content[name.replace("_", " ")] += 1
        for mapping in case["mitre_attack"]:
            mitre[mapping["technique_id"]] += 1
        for item in case["threat_intelligence"]:
            intel = item["threat_intelligence"]
            if intel.get("matches"):
                result, blocked = "Blocklist match", blocked + 1
            elif intel.get("allowlist_matches"):
                result, allowed = "Allowlisted", allowed + 1
            else:
                result = intel.get("status", "unknown").replace("_", " ")
            urls.append((item["url"], result, case["case"]["case_id"]))

    scores = [c["assessment"]["risk_score"] for c in cases]
    return {
        "kpis": [
            ("Total cases", len(cases)),
            ("High and critical", severity["high"] + severity["critical"]),
            ("Average score", round(sum(scores) / len(scores)) if scores else 0),
            ("Blocklist hits", blocked),
            ("Allowlist hits", allowed),
        ],
        "severity": [(s.title(), severity[s]) for s in ("critical", "high", "medium", "low")],
        "layers": layers.most_common(),
        "rules": rules.most_common(6),
        "auth": auth.most_common(),
        "content": content.most_common(),
        "mitre": mitre.most_common(),
        "urls": urls[:25],
        "timeline": timeline(cases),
        "recipients": Counter(
            address.lower()
            for c in cases
            for _, address in getaddresses([c["email"].get("to") or ""])
            if "@" in address
        ).most_common(5),
        "senders": Counter(
            parseaddr(c["email"].get("from") or "")[1].split("@")[-1].lower()
            for c in cases
            if "@" in parseaddr(c["email"].get("from") or "")[1]
        ).most_common(5),
        "verdicts": [sum(c["analyst"]["verdict"] == v for c in cases) for v in VERDICTS],
        "byseverity": [
            (level.title(), [
                sum(c["assessment"]["severity"] == level
                    and c["analyst"]["verdict"] == v for c in cases)
                for v in ("true positive", "false positive", "undetermined")
            ])
            for level in ("critical", "high", "medium", "low")
        ],
        "fp_rules": Counter(
            f'{f["rule_id"]} {f["title"]}'
            for c in cases if c["analyst"]["verdict"] == "false positive"
            for f in c["findings"]
        ).most_common(8),
    }


@app.after_request
def secure_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
        "script-src 'unsafe-inline'; form-action 'self'"
    )
    return response


@app.get("/favicon.ico")
def favicon():
    return app.send_static_file("logo.png")


@app.get("/")
def dashboard():
    cases = load_cases()
    return render_template("app.html", page="home", cases=cases, st=statistics(cases))


@app.get("/cases")
def case_list():
    return render_template("app.html", page="cases", cases=load_cases())


@lru_cache(maxsize=1)
def intel_counts():
    """Count indicators per feed and type. Cached because the table is large."""
    with database_connection() as connection:
        return [tuple(row) for row in connection.execute(
            "SELECT s.source_name, i.indicator_type, COUNT(*) "
            "FROM indicator_sources s JOIN indicators i USING (indicator_id) "
            "GROUP BY 1, 2 ORDER BY 3 DESC"
        )]


@app.get("/intel")
def threat_intel():
    query = request.args.get("q", "").strip()[:2000]
    value = query.replace("hxxp", "http").replace("[.]", ".")
    result = enrich_indicator(value) if value else None
    return render_template(
        "intel.html", q=query, result=result, counts=intel_counts(),
        urls=statistics(load_cases())["urls"],
    )



@lru_cache(maxsize=1024)
def case_name(case_id: str) -> str:
    """The case's email subject, used as its readable name."""
    path = CASES / case_id / "case.json"
    try:
        case = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return case_id[:8]
    return case["email"].get("subject") or "(no subject)"


app.jinja_env.globals["case_name"] = case_name


def collect_iocs(cases: list) -> list:
    """Return (type, value, case IDs) for every indicator across all cases."""
    found = {}
    for case in cases:
        for kind, values in (case.get("iocs") or {}).items():
            for value in values:
                found.setdefault((kind, str(value)), set()).add(case["case"]["case_id"])
    return sorted(
        ((kind, value, sorted(ids)) for (kind, value), ids in found.items()),
        key=lambda row: (-len(row[2]), row[0], row[1]),
    )


@app.get("/iocs")
def iocs():
    rows = [
        (kind.replace("_", " "), app.jinja_env.filters["defang"](value), ids,
         kind.replace("_", " "), None)
        for kind, value, ids in collect_iocs(load_cases())
    ]
    return render_template(
        "list.html", title="Indicators of compromise", first="Type",
        second="Indicator", groups=[(None, rows)],
        options=sorted({row[3] for row in rows}), export=True,
    )


@app.get("/iocs.csv")
def iocs_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["type", "indicator", "number of cases", "case names"])
    for kind, value, ids in collect_iocs(load_cases()):
        names = " | ".join(f"{case_name(i)} ({i[:8]})" for i in ids)
        # Stop spreadsheet programs from running a value as a formula.
        row = [
            "'" + text if text.startswith(("=", "+", "-", "@")) else text
            for text in (kind, value, names)
        ]
        writer.writerow([row[0], row[1], len(ids), row[2]])
    return app.response_class(
        "\ufeff" + output.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=iocs.csv"},
    )


@app.get("/mitre")
def mitre():
    found = {}
    for case in load_cases():
        for item in case["mitre_attack"]:
            key = (item["technique_id"], item["technique_name"])
            found.setdefault(key, set()).add(case["case"]["case_id"])
    tables = {}
    for (technique, name), ids in sorted(found.items()):
        parent = technique.split(".")[0]
        label = f"{parent} {PARENT_TECHNIQUES.get(parent, '')}".strip()
        tables.setdefault(label, []).append(
            (technique, name, sorted(ids), label, None)
        )
    return render_template(
        "list.html", title="MITRE ATT&CK techniques", first="Technique",
        second="Name", groups=sorted(tables.items()), options=sorted(tables),
    )


@app.get("/campaigns")
def campaigns():
    """Group cases that share a sender domain or a link's host."""
    found = {}
    for case in load_cases():
        case_id = case["case"]["case_id"]
        sender = parseaddr(case["email"].get("from") or "")[1]
        if "@" in sender:
            key = ("Sender domain", sender.split("@")[-1].lower())
            found.setdefault(key, set()).add(case_id)
        for item in case["threat_intelligence"]:
            host = urlsplit(item["url"]).hostname
            if host:
                found.setdefault(("Link host", host), set()).add(case_id)
    rows = []
    for (kind, value), ids in found.items():
        if len(ids) < 2:
            continue
        intel = enrich_indicator(value)
        if intel.get("matches"):
            status = "Blocklist match"
        elif intel.get("allowlist_matches"):
            status = "Allowlist match"
        else:
            status = "No match"
        rows.append((kind, app.jinja_env.filters["defang"](value),
                     sorted(ids), kind, status))
    rows.sort(key=lambda row: -len(row[2]))
    return render_template(
        "list.html", title="Campaigns (shared by 2 or more cases)",
        first="Shared by", second="Value", groups=[(None, rows)],
        options=sorted({row[3] for row in rows}), show_status=True,
    )


TRIAGE_LOG = ROOT / "output" / "triage_log.json"


def read_triage_log() -> list:
    if not TRIAGE_LOG.is_file():
        return []
    return json.loads(TRIAGE_LOG.read_text(encoding="utf-8"))


def normalize(kind: str, value: str) -> str:
    """Return the stored form of an indicator, or raise ValueError."""
    value = value.strip().replace("hxxp", "http").replace("[.]", ".")
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    cleaner = normalize_feed_url if kind == "url" else normalize_feed_domain
    result = cleaner(value)
    if not result:
        raise ValueError(f"Not a valid {kind}.")
    return result


def change_blocklist(kind: str, value: str, add: bool) -> None:
    """Add or remove an analyst entry. Feed updates do not touch these."""
    now = datetime.now(timezone.utc).isoformat()
    with database_connection() as db:
        if add:
            domain = value if kind == "domain" else None
            db.execute(
                "INSERT OR IGNORE INTO indicators "
                "(indicator_type, indicator, domain, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?)", (kind, value, domain, now, now))
        row = db.execute(
            "SELECT indicator_id FROM indicators "
            "WHERE indicator_type = ? AND indicator = ?", (kind, value)).fetchone()
        if row is None:
            return
        if add:
            db.execute(
                "INSERT OR IGNORE INTO indicator_sources "
                "(indicator_id, feed_id, source_name, feed_type, line_number, last_seen) "
                "VALUES (?, 'analyst', 'Analyst triage', 'internal', 1, ?)",
                (row[0], now))
        else:
            db.execute("DELETE FROM indicator_sources "
                       "WHERE indicator_id = ? AND feed_id = 'analyst'", (row[0],))
            db.execute("DELETE FROM indicators WHERE indicator_id = ? AND NOT EXISTS "
                       "(SELECT 1 FROM indicator_sources WHERE indicator_id = ?)",
                       (row[0], row[0]))


@app.route("/triage", methods=["GET", "POST"])
def triage():
    error = None
    log = read_triage_log()
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            abort(403)
        form = request.form
        action, list_name, kind = (form.get(k) for k in ("action", "list", "type"))
        reason = form.get("reason", "").strip()[:500]
        author = form.get("author", "").strip()[:60]
        expires = form.get("expires", "").strip()
        author = session["user"]
        if (action not in ("add", "remove") or list_name not in ("blocklist", "allowlist")
                or kind not in ("url", "domain", "ip")):
            abort(400)
        try:
            if not reason or not author:
                raise ValueError("A reason and your name are required.")
            value = normalize(kind, form.get("value", ""))
            if list_name == "blocklist":
                change_blocklist(kind, value, action == "add")
                expires = ""
            elif action == "add":
                expires = f"{expires}T23:59:59+00:00" if expires else ""
                add_allowlist_entry(value, kind, reason, expires_at=expires or None)
            else:
                remove_allowlist_entry(value, kind)
        except ValueError as problem:
            error = str(problem)
        else:
            log.append({
                "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "action": action, "list": list_name, "type": kind, "value": value,
                "reason": reason, "author": author, "expires": expires[:10],
            })
            TRIAGE_LOG.parent.mkdir(parents=True, exist_ok=True)
            TRIAGE_LOG.write_text(json.dumps(log, indent=2), encoding="utf-8")
            intel_counts.cache_clear()
            return redirect("/triage")

    active = {}
    for entry in log:
        key = (entry["list"], entry["type"], entry["value"])
        if entry["action"] == "add":
            active[key] = entry
        else:
            active.pop(key, None)
    return render_template("triage.html", active=list(active.values()),
                           log=log[::-1], error=error)


@app.get("/cases/<uuid:case_id>")
def case_report(case_id):
    path = CASES / str(case_id) / "case.json"
    if not path.is_file():
        abort(404)
    case = load_case(path)
    case["editable"] = True
    case["users"] = app.jinja_env.globals["user_names"]()
    case["access"] = app.extensions["vigilia_access"]()
    case["role_names"] = {r: app.jinja_env.globals["role_name"](r)
                          for r in [case["analyst"].get("escalated_to")] if r}
    return generate_html_report(case)


@app.post("/cases/<uuid:case_id>/review")
def review_case(case_id):
    origin = request.headers.get("Origin")
    if origin and urlsplit(origin).netloc != request.host:
        abort(403)
    path = CASES / str(case_id) / "case.json"
    if not path.is_file():
        abort(404)
    status = request.form.get("status")
    verdict = request.form.get("verdict")
    note = request.form.get("note", "").strip()
    author = request.form.get("author", "").strip() or "Analyst"
    author = session["user"]
    if status not in STATUSES or verdict not in VERDICTS:
        abort(400, "Invalid status or verdict.")
    if len(note) > 2000 or len(author) > 60:
        abort(400, "The note or name is too long.")

    case = load_case(path)
    review = case["analyst"]
    if status == "escalated" and not review.get("escalated_to"):
        abort(400, "Use the Escalate button to escalate a case.")
    if status == "resolved" and verdict == "undetermined":
        abort(400, "Choose a verdict before resolving a case.")
    if status != "escalated":
        review["escalated_to"] = ""
    case["case"]["status"] = review["status"] = status
    review["verdict"] = verdict
    if note:
        time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        review["notes"].append({"time": time, "author": author, "text": note})
    path.with_name("analyst.json").write_text(
        json.dumps(review, indent=2), encoding="utf-8"
    )
    path.with_name("report.html").write_text(
        generate_html_report(case), encoding="utf-8"
    )
    return redirect(f"/cases/{case_id}#review")


@app.post("/analyze")
def analyze():
    origin = request.headers.get("Origin")
    if origin and urlsplit(origin).netloc != request.host:
        abort(403)
    upload = request.files["eml"] if "eml" in request.files else None
    if not upload or not upload.filename.lower().endswith(".eml"):
        abort(400, "Choose an .eml file.")
    result = run_pipeline(
        upload.read(),
        output_dir=ROOT / "output",
        forward_to_splunk="splunk" in request.form,
        include_ml=True,
        include_vt=True,
        trusted_authserv_id=os.getenv("TRUSTED_AUTHSERV_ID") or None,
    )
    return redirect(f'/cases/{result["case_report"]["case"]["case_id"]}')


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
