import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, redirect, render_template, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

load_dotenv()  # reads the secrets from the .env file

app = Flask(__name__)

# ---------------------------------------------------------------
# 1. SECRETS: they come from .env, never written in the code
# ---------------------------------------------------------------
app.secret_key = os.environ.get("SECRET_KEY")      # signs the session cookie
box = Fernet(os.environ.get("DATA_KEY"))           # encrypts the note field
app.config["DB_PATH"] = os.environ.get("DB_PATH", "canarytrap.db")

# ---------------------------------------------------------------
# 2. SECURE SESSION COOKIE
# ---------------------------------------------------------------
app.config["SESSION_COOKIE_HTTPONLY"] = True    # JavaScript cannot read it
app.config["SESSION_COOKIE_SECURE"] = True      # only sent over HTTPS
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"   # not sent on cross-site POSTs
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

# ---------------------------------------------------------------
# 3. THE THREE NEW DEFENCES
#    Each has an on/off switch in .env, only for the demo.
# ---------------------------------------------------------------
app.config["WTF_CSRF_ENABLED"] = os.environ.get("DEFENCE_CSRF") != "off"
app.config["RATELIMIT_ENABLED"] = os.environ.get("DEFENCE_RATE_LIMIT") != "off"
app.config["HEADERS_ENABLED"] = os.environ.get("DEFENCE_HEADERS") != "off"

# New concept 1: CSRF. Every POST form must carry a secret token.
csrf = CSRFProtect(app)

# New concept 2: rate limiting. Counts requests per IP address.
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")


# New concept 3: security headers. They stop other sites framing our pages.
@app.after_request
def add_security_headers(response):
    if app.config["HEADERS_ENABLED"]:
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'")
    return response


# ---------------------------------------------------------------
# 4. ONE ERROR PAGE: every error shows the same page, no details
# ---------------------------------------------------------------
@app.errorhandler(HTTPException)
def error_page(error):
    return render_template("error.html", code=error.code), error.code


# ---------------------------------------------------------------
# 5. HELPERS
# ---------------------------------------------------------------
def run_sql(sql, values=()):
    """Runs one SQL command. The ? marks keep the data apart from the
    command, so an attacker cannot inject SQL (parameterized query)."""
    db = sqlite3.connect(app.config["DB_PATH"])
    db.row_factory = sqlite3.Row
    try:
        rows = db.execute(sql, values).fetchall()
        db.commit()
        return rows
    finally:
        db.close()


def get_my_trap(trap_id):
    """Returns the trap, but only if it belongs to the logged-in user."""
    rows = run_sql("SELECT * FROM traps WHERE id = ?", (trap_id,))
    if not rows:
        abort(404)                              # no such trap
    if rows[0]["user_id"] != session["user_id"]:
        abort(403)                              # someone else's trap
    return rows[0]


# ---------------------------------------------------------------
# 6. ROUTES
# ---------------------------------------------------------------
@app.route("/")
def home():
    return redirect("/traps")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])    # new concept 2
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        rows = run_sql("SELECT * FROM users WHERE username = ?", (username,))
        # We compare hashes. The real password is never stored.
        if rows and check_password_hash(rows[0]["password_hash"], password):
            session.clear()
            session.permanent = True            # turns on the 30 minute limit
            session["user_id"] = rows[0]["id"]
            session["username"] = username
            return redirect("/traps")
        app.logger.warning("Login failed")      # never log the password
        message = "Wrong username or password."
    return render_template("login.html", message=message)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


@app.route("/traps", methods=["GET", "POST"])
def traps():
    if "user_id" not in session:
        return redirect("/login")

    message = None
    if request.method == "POST":
        name = request.form.get("name", "")
        note = request.form.get("note", "")
        # Allowlist: only these characters are accepted
        if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", name):
            message = "Name: letters, numbers, spaces and . _ - only"
        elif not re.fullmatch(r"[A-Za-z0-9 .,_/-]{1,200}", note):
            message = "Note: letters, numbers, spaces and . , _ / - only"
        else:
            run_sql("INSERT INTO traps (user_id, name, note_encrypted, secret_key)"
                    " VALUES (?, ?, ?, ?)",
                    (session["user_id"], name, box.encrypt(note.encode()),
                     secrets.token_urlsafe(16)))
            return redirect("/traps")

    # Only this user's traps
    my_traps = run_sql("SELECT id, name FROM traps WHERE user_id = ?",
                       (session["user_id"],))
    return render_template("traps.html", traps=my_traps, message=message)


@app.route("/traps/<int:trap_id>")
def trap_detail(trap_id):
    if "user_id" not in session:
        return redirect("/login")
    trap = get_my_trap(trap_id)
    alerts = run_sql("SELECT * FROM alerts WHERE trap_id = ? ORDER BY id DESC",
                     (trap_id,))
    note = box.decrypt(trap["note_encrypted"]).decode()
    link = request.host_url + "t/" + trap["secret_key"]
    return render_template("detail.html", trap=trap, note=note,
                           link=link, alerts=alerts)


@app.route("/traps/<int:trap_id>/delete", methods=["POST"])
def delete_trap(trap_id):
    if "user_id" not in session:
        return redirect("/login")
    get_my_trap(trap_id)                        # checks the owner first
    run_sql("DELETE FROM alerts WHERE trap_id = ?", (trap_id,))
    run_sql("DELETE FROM traps WHERE id = ?", (trap_id,))
    app.logger.info("Trap %s deleted by user %s", trap_id, session["user_id"])
    return redirect("/traps")


# The decoy link. No login, because the intruder is the one who opens it.
@app.route("/t/<key>")
@limiter.limit("10 per minute")
def trap_link(key):
    rows = run_sql("SELECT id FROM traps WHERE secret_key = ?", (key,))
    if rows:
        run_sql("INSERT INTO alerts (trap_id, seen_at, ip, user_agent)"
                " VALUES (?, ?, ?, ?)",
                (rows[0]["id"], datetime.now().strftime("%Y-%m-%d %H:%M"),
                 request.remote_addr, request.headers.get("User-Agent", "")))
        app.logger.warning("Trap %s was opened", rows[0]["id"])
    # Same answer for real and fake links, so nobody can tell them apart
    return "This document is no longer available."


if __name__ == "__main__":
    # HOST is 127.0.0.1 on your laptop and 0.0.0.0 inside Docker
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000,
            ssl_context="adhoc")    # HTTPS, as in the lab
