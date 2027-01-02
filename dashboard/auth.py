"""Login, roles, case assignment and audit log for the dashboard.

Create a user from the project root:  python -m dashboard.auth NAME ROLE
"""

import getpass
import json
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import abort, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent.parent
# role: (display name, permissions, roles it may escalate to)
ALL = "analyze review assign triage escalate audit"
WORK = "analyze review escalate"
SENIOR = "analyze review escalate triage assign"
ROLES = {
    "admin": ("System Administrator", ALL, "soc_manager incident_responder"),
    "soc_manager": ("SOC Manager", ALL, "incident_responder forensics"),
    "soc_tier1": ("SOC Analyst Tier 1", WORK, "soc_tier2 soc_manager"),
    "soc_tier2": ("SOC Analyst Tier 2", SENIOR,
                  "soc_tier3 incident_responder threat_intel soc_manager"),
    "soc_tier3": ("SOC Analyst Tier 3 / Threat Hunter", SENIOR,
                  "incident_responder forensics soc_manager"),
    "incident_responder": ("Incident Responder", SENIOR,
                           "forensics network_security_admin soc_manager"),
    "forensics": ("Digital Forensics Analyst", WORK, "incident_responder soc_manager"),
    "threat_intel": ("Threat Intelligence Analyst", "analyze review escalate triage",
                     "incident_responder soc_manager"),
    "security_engineer": ("Security / Detection Engineer",
                          "analyze review escalate triage", "soc_tier3 soc_manager"),
    "network_security_admin": ("Network Security Administrator",
                               "review escalate triage", "incident_responder soc_manager"),
    "network_analyst": ("Network Analyst", "review escalate",
                        "network_security_admin incident_responder"),
    "auditor": ("Compliance Auditor (read only)", "audit", ""),
}


def role_of(account: dict) -> str:
    # Accounts made before this change used "analyst".
    role = account.get("role", "")
    return "soc_tier1" if role == "analyst" else role


def can(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, ("", "", ""))[1].split()


def may_handle(role: str, review: dict) -> bool:
    """A case waiting on an escalation belongs to the receiving role."""
    pending = review.get("escalated_to")
    return not pending or role in (pending, "admin", "soc_manager")
PUBLIC = {"login", "static", "favicon"}
failures: dict = {}


def read_json(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def add_user(folder: Path, name: str, password: str, role: str) -> None:
    if role not in ROLES or not name.strip() or len(password) < 10:
        raise ValueError(f"Use a name, 10+ characters and one role: {', '.join(ROLES)}")
    users = read_json(folder / "users.json", {})
    users[name.strip()] = {"hash": generate_password_hash(password), "role": role,
                           "disabled": False}
    write_json(folder / "users.json", users)


def init_auth(app, cases: Path) -> None:
    app.config.setdefault("AUTH_DIR", ROOT / "output")
    app.config.setdefault("CASES_DIR", cases)
    key_file = Path(app.config["AUTH_DIR"]) / "secret_key"
    if not key_file.is_file():
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(secrets.token_hex(32), encoding="utf-8")
    app.secret_key = key_file.read_text(encoding="utf-8")
    app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True)

    def folder() -> Path:
        return Path(app.config["AUTH_DIR"])

    def users() -> dict:
        return read_json(folder() / "users.json", {})

    def case_folder(case_id) -> Path:
        path = Path(app.config["CASES_DIR"]) / str(case_id)
        if not (path / "case.json").is_file():
            abort(404)
        return path

    def read_review(case_id) -> dict:
        return read_json(case_folder(case_id) / "analyst.json",
                         {"verdict": "undetermined", "notes": []})

    def save_review(case_id, review: dict) -> None:
        write_json(case_folder(case_id) / "analyst.json", review)

    def audit(action: str, detail: str = "") -> None:
        log = read_json(folder() / "audit_log.json", [])
        log.append({
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "user": session.get("user", "-"), "action": action, "detail": detail,
        })
        write_json(folder() / "audit_log.json", log)

    @app.before_request
    def protect():
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and urlsplit(origin).netloc != request.host:
                abort(403)
        if request.endpoint in PUBLIC:
            return None
        account = users().get(session.get("user", ""))
        if not account or account.get("disabled"):
            session.clear()
            return redirect("/login")
        role = session["role"] = role_of(account)
        if request.method != "POST":
            return None
        path = request.path
        needed = ("analyze" if path == "/analyze" else
                  "triage" if path == "/triage" else
                  "escalate" if path.endswith("/escalate") else
                  "review" if path.startswith("/cases/") else None)
        if needed and not can(role, needed):
            abort(403, f"Your role cannot do this ({needed}).")
        if path.startswith("/cases/") and not path.endswith("/escalate"):
            if not may_handle(role, read_review(request.view_args["case_id"])):
                abort(403, "This case was escalated to another role.")
        return None

    @app.after_request
    def record(response):
        if request.method == "POST" and response.status_code < 400 and request.endpoint not in PUBLIC:
            fields = ", ".join(
                f"{k}={v[:100]}" for k, v in request.form.items() if k != "password")
            audit(request.path, fields)
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            name = request.form.get("user", "").strip()
            count, since = failures.get(name, (0, 0))
            account = users().get(name)
            if count >= 5 and time.time() - since < 300:
                error = "Too many attempts. Try again in 5 minutes."
            elif account and not account.get("disabled") and check_password_hash(account["hash"], request.form.get("password", "")):
                failures.pop(name, None)
                session.clear()
                session.update(user=name, role=role_of(account))
                audit("login")
                return redirect("/")
            else:
                failures[name] = (count + 1, time.time())
                audit("failed login", name[:60])
                error = "Wrong name or password."
        return render_template("auth.html", page="login", error=error, no_users=not users())

    @app.get("/account")
    def account():
        role = session["role"]
        log = read_json(folder() / "audit_log.json", []) if can(role, "audit") else []
        queue = []
        for path in Path(app.config["CASES_DIR"]).glob("*/analyst.json"):
            review = read_json(path, {})
            if review.get("escalated_to") == role:
                case = read_json(path.with_name("case.json"), {})
                queue.append({
                    "id": path.parent.name,
                    "subject": case.get("email", {}).get("subject") or "(no subject)",
                    **review["escalations"][-1],
                })
        accounts = []
        if role == "admin":
            accounts = [(n, role_of(a), a.get("disabled", False))
                        for n, a in sorted(users().items())]
        return render_template("auth.html", page="account", user=session["user"],
                               role=ROLES[role][0], queue=queue, accounts=accounts,
                               roles=[(r, v[0]) for r, v in ROLES.items()],
                               show_log=can(role, "audit"), log=log[::-1][:200])

    @app.post("/users")
    def manage_users():
        if session["role"] != "admin":
            abort(403, "Only an admin can manage users.")
        action = request.form.get("action")
        name = request.form.get("user", "").strip()[:60]
        role = request.form.get("role", "")
        password = request.form.get("password", "")
        accounts = users()
        if action == "create":
            if name in accounts:
                abort(400, "That name already exists.")
            try:
                add_user(folder(), name, password, role)
            except ValueError as problem:
                abort(400, str(problem))
            return redirect("/account")
        if name not in accounts:
            abort(400, "Unknown user.")
        # An admin cannot lock themselves out.
        if name == session["user"] and action in ("role", "disable"):
            abort(400, "Another admin must change your own access.")
        if action == "role" and role in ROLES:
            accounts[name]["role"] = role
        elif action in ("disable", "enable"):
            accounts[name]["disabled"] = action == "disable"
        elif action == "password" and len(password) >= 10:
            accounts[name]["hash"] = generate_password_hash(password)
        else:
            abort(400, "Invalid change. Passwords need 10+ characters.")
        write_json(folder() / "users.json", accounts)
        return redirect("/account")

    @app.post("/logout")
    def logout():
        audit("logout")
        session.clear()
        return redirect("/login")

    @app.post("/cases/<uuid:case_id>/assign")
    def assign(case_id):
        review = read_review(case_id)
        assignee = request.form.get("assignee", "")
        if assignee and assignee not in app.jinja_env.globals["user_names"]():
            abort(400, "Unknown user.")
        # Without the assign permission: take a free case or release your own.
        me = session["user"]
        if not can(session["role"], "assign") and (
                assignee not in ("", me) or review.get("assignee", "") not in ("", me)):
            abort(403, "Your role cannot reassign another person's case.")
        review["assignee"] = assignee
        if assignee and review.get("status", "open") in ("open", "new"):
            review["status"] = "in progress"
        save_review(case_id, review)
        return redirect(f"/cases/{case_id}#review")

    @app.post("/cases/<uuid:case_id>/escalate")
    def escalate(case_id):
        review = read_review(case_id)
        role = session["role"]
        if not may_handle(role, review):
            abort(403, "This case was escalated to another role.")
        target = request.form.get("to", "")
        reason = request.form.get("reason", "").strip()[:1000]
        if target not in ROLES[role][2].split() or not reason:
            abort(400, "Choose who to escalate to and give a reason.")
        review.setdefault("escalations", []).append({
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "by": session["user"], "to": target, "reason": reason, "accepted_by": "",
        })
        review.update(escalated_to=target, assignee="", status="escalated")
        save_review(case_id, review)
        return redirect(f"/cases/{case_id}#review")

    @app.post("/cases/<uuid:case_id>/accept")
    def accept(case_id):
        review = read_review(case_id)
        if not review.get("escalated_to"):
            abort(400, "There is no escalation to accept.")
        review["escalations"][-1]["accepted_by"] = session["user"]
        review.update(escalated_to="", assignee=session["user"], status="in progress")
        save_review(case_id, review)
        return redirect(f"/cases/{case_id}#review")

    app.jinja_env.globals["role_name"] = lambda role: ROLES.get(role, (role,))[0]
    app.extensions["vigilia_access"] = lambda: {
        "can_review": can(session["role"], "review"),
        "can_escalate": can(session["role"], "escalate"),
        "role": session["role"],
        "targets": [(r, ROLES[r][0]) for r in ROLES[session["role"]][2].split()],
    }
    app.jinja_env.globals["user_names"] = lambda: sorted(
        name for name, a in users().items() if not a.get("disabled"))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python -m dashboard.auth NAME ROLE\nRoles: " + ", ".join(ROLES))
    add_user(ROOT / "output", sys.argv[1], getpass.getpass("Password: "), sys.argv[2])
    print("User saved.")