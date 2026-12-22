import os
import re
import secrets
import sqlite3
from datetime import datetime

from flask import Flask, abort,redirect, render_template, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash
from cryptography.fernet import Fernet
from dotenv import load_dotenv

# Load settings from .env
load_dotenv()

app = Flask(__name__)

# 1. Application settings
app.secret_key = os.environ.get("SECRET_KEY")
app.config["DB_PATH"] = os.environ.get("DB_PATH", "canarytrap.db")

# 2. Security settings
app.config["WTF_CSRF_ENABLED"] = os.environ.get("DEFENCE_CSRF") != "off"
app.config["RATELIMIT_ENABLED"] = os.environ.get("DEFENCE_RATE_LIMIT") != "off"
app.config["HEADERS_ENABLED"] = os.environ.get("DEFENCE_HEADERS") != "off"

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri="memory://"
)

# Encryption key
box = Fernet(os.environ.get("DATA_KEY").encode())


# 3. Security headers
@app.after_request
def add_security_headers(response):
    if app.config["HEADERS_ENABLED"]:
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'"
        )

    return response


# 4. Error page
@app.errorhandler(HTTPException)
def error_page(error):
    return render_template("error.html", code=error.code), error.code


# 5. Database function
def run_sql(sql, values=()):
    db = sqlite3.connect(app.config["DB_PATH"])
    db.row_factory = sqlite3.Row

    try:
        result = db.execute(sql, values).fetchall()
        db.commit()
        return result
    finally:
        db.close()


# 6. Check trap ownership
def get_my_trap(trap_id):
    traps = run_sql("SELECT * FROM traps WHERE id = ?", (trap_id,))

    if not traps:
     print("Trap not found")
    if traps[0]["user_id"] != session["user_id"]:
     abort(403, "You do not own this trap.")

    return traps[0]


# 7. Home page
@app.route("/")
def home():
    return redirect("/traps")


# 8. Login
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        users = run_sql(
            "SELECT * FROM users WHERE username = ?", (username,)
        )

        if users and check_password_hash(users[0]["password_hash"], password):
            session["user_id"] = users[0]["id"]
            session["username"] = username
            return redirect("/traps")

        print("Login failed")
        message = "Wrong username or password."
    else:
        message = None

    return render_template("login.html", message=message)


# 9. Logout
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


# 10. Create and view traps
@app.route("/traps", methods=["GET", "POST"])
def traps():
    if "user_id" not in session:
        return redirect("/login")



    if request.method == "POST":
        name = request.form.get("name", "")
        note = request.form.get("note", "")

        if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", name):
           print("Invalid name.")

        elif not re.fullmatch(r"[A-Za-z0-9 .,_/-]{1,200}", note):
            print("Invalid note.")

        else:
            run_sql(
                "INSERT INTO traps (user_id, name, note_encrypted, secret_key) VALUES (?, ?, ?, ?)",
                (
                    session["user_id"],
                    name,
                    box.encrypt(note.encode()),
                    secrets.token_urlsafe(16)
                )
            )

            return redirect("/traps")

    my_traps = run_sql(
        "SELECT id, name FROM traps WHERE user_id = ?",
        (session["user_id"],)
    )

    return render_template("traps.html", traps=my_traps)


# 11. View trap details
@app.route("/traps/<int:trap_id>")
def trap_detail(trap_id):
    if "user_id" not in session:
        return redirect("/login")

    trap = get_my_trap(trap_id)

    alerts = run_sql(
        "SELECT * FROM alerts WHERE trap_id = ? ORDER BY id DESC",
        (trap_id,)
    )

    note = box.decrypt(trap["note_encrypted"]).decode()
    link = request.host_url + "t/" + trap["secret_key"]

    return render_template(
        "detail.html",
        trap=trap,
        note=note,
        link=link,
        alerts=alerts
    )


# 12. Delete a trap
@app.route("/traps/<int:trap_id>/delete", methods=["POST"])
def delete_trap(trap_id):
    if "user_id" not in session:
        return redirect("/login")

    get_my_trap(trap_id)

    run_sql("DELETE FROM alerts WHERE trap_id = ?", (trap_id,))
    run_sql("DELETE FROM traps WHERE id = ?", (trap_id,))

    return redirect("/traps")


# 13. Decoy link
@app.route("/t/<key>")
def trap_link(key):
    traps = run_sql(
        "SELECT id FROM traps WHERE secret_key = ?",
        (key,)
    )

    if traps:
        run_sql(
            "INSERT INTO alerts (trap_id, seen_at, ip, user_agent) VALUES (?, ?, ?, ?)",
            (
                traps[0]["id"],
                datetime.now().strftime("%Y-%m-%d %H:%M"),
                request.remote_addr,
                request.headers.get("User-Agent", "")
            )
        )

    return "This document is no longer available."


# 14. Start the application
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        ssl_context="adhoc"
    )