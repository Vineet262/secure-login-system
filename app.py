import os
import io
import re
import base64
import sqlite3
import pyotp
import qrcode
from datetime import timedelta
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, jsonify, abort)
from flask_bcrypt import Bcrypt

# ──────────────────────────────────────────────
# App Configuration
# ──────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.urandom(32)          # Rotate on every restart (swap for env-var in prod)
app.permanent_session_lifetime = timedelta(minutes=30)

bcrypt = Bcrypt(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

# ──────────────────────────────────────────────
# Database Bootstrap
# ──────────────────────────────────────────────
def get_db():
    """Return a thread-local SQLite connection with row-factory."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT    NOT NULL,
                totp_secret   TEXT,
                totp_enabled  INTEGER NOT NULL DEFAULT 0,
                created_at    DATETIME DEFAULT (datetime('now')),
                last_login    DATETIME
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                username   TEXT NOT NULL,
                ip_address TEXT,
                success    INTEGER NOT NULL DEFAULT 0,
                attempted_at DATETIME DEFAULT (datetime('now'))
            );
        """)


init_db()

# ──────────────────────────────────────────────
# Validation Helpers
# ──────────────────────────────────────────────
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_]{3,30}$')
EMAIL_RE    = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')

def validate_username(u: str):
    if not u or not USERNAME_RE.match(u):
        return "Username must be 3–30 characters (letters, digits, underscore)."
    return None

def validate_email(e: str):
    if not e or not EMAIL_RE.match(e):
        return "Please enter a valid email address."
    return None

def validate_password(p: str):
    errs = []
    if len(p) < 8:
        errs.append("at least 8 characters")
    if not re.search(r'[A-Z]', p):
        errs.append("one uppercase letter")
    if not re.search(r'[a-z]', p):
        errs.append("one lowercase letter")
    if not re.search(r'\d', p):
        errs.append("one digit")
    if not re.search(r'[^a-zA-Z0-9]', p):
        errs.append("one special character")
    if errs:
        return "Password needs: " + ", ".join(errs) + "."
    return None

# ──────────────────────────────────────────────
# Rate-limit: max 5 failed attempts per IP per 15 min
# ──────────────────────────────────────────────
def check_rate_limit(ip: str) -> bool:
    with get_db() as conn:
        row = conn.execute("""
            SELECT COUNT(*) as cnt FROM login_attempts
            WHERE ip_address = ?
              AND success = 0
              AND attempted_at > datetime('now', '-15 minutes')
        """, (ip,)).fetchone()
    return row["cnt"] >= 5


def record_attempt(username: str, ip: str, success: bool):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO login_attempts (username, ip_address, success) VALUES (?,?,?)",
            (username, ip, 1 if success else 0)
        )

# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# ── Register ──────────────────────────────────
@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    errors = {}
    form   = {}

    if request.method == "POST":
        form["username"] = request.form.get("username", "").strip()
        form["email"]    = request.form.get("email",    "").strip()
        password         = request.form.get("password", "")
        confirm          = request.form.get("confirm",  "")

        if e := validate_username(form["username"]):
            errors["username"] = e
        if e := validate_email(form["email"]):
            errors["email"] = e
        if e := validate_password(password):
            errors["password"] = e
        elif password != confirm:
            errors["confirm"] = "Passwords do not match."

        if not errors:
            pw_hash = bcrypt.generate_password_hash(password).decode("utf-8")
            try:
                with get_db() as conn:
                    # Parameterised query — immune to SQL injection
                    conn.execute(
                        "INSERT INTO users (username, email, password_hash) VALUES (?,?,?)",
                        (form["username"], form["email"], pw_hash)
                    )
                flash("Account created! Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errors["general"] = "Username or email already registered."

    return render_template("register.html", errors=errors, form=form)


# ── Login ─────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    errors = {}

    if request.method == "POST":
        ip       = request.remote_addr
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Rate limiting
        if check_rate_limit(ip):
            errors["general"] = "Too many failed attempts. Please wait 15 minutes."
            return render_template("login.html", errors=errors)

        with get_db() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

        valid = user and bcrypt.check_password_hash(user["password_hash"], password)

        if not valid:
            record_attempt(username, ip, False)
            errors["general"] = "Invalid username or password."
        else:
            record_attempt(username, ip, True)

            if user["totp_enabled"]:
                # Store pending user id; force 2FA screen
                session["pending_2fa_user"] = user["id"]
                return redirect(url_for("verify_2fa"))

            # Regenerate session to prevent fixation
            session.clear()
            session.permanent = True
            session["user_id"]  = user["id"]
            session["username"] = user["username"]

            with get_db() as conn:
                conn.execute(
                    "UPDATE users SET last_login = datetime('now') WHERE id = ?",
                    (user["id"],)
                )

            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

    return render_template("login.html", errors=errors)


# ── Two-Factor Verify ─────────────────────────
@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    if "pending_2fa_user" not in session:
        return redirect(url_for("login"))

    errors = {}
    if request.method == "POST":
        code    = request.form.get("code", "").strip()
        user_id = session["pending_2fa_user"]

        with get_db() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()

        totp  = pyotp.TOTP(user["totp_secret"])
        valid = totp.verify(code, valid_window=1)   # ±30 s tolerance

        if not valid:
            errors["code"] = "Invalid or expired code. Please try again."
        else:
            session.clear()
            session.permanent = True
            session["user_id"]  = user["id"]
            session["username"] = user["username"]

            with get_db() as conn:
                conn.execute(
                    "UPDATE users SET last_login = datetime('now') WHERE id = ?",
                    (user["id"],)
                )
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

    return render_template("verify_2fa.html", errors=errors)


# ── Dashboard ─────────────────────────────────
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Please log in to access the dashboard.", "warning")
        return redirect(url_for("login"))

    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
        recent = conn.execute("""
            SELECT * FROM login_attempts
            WHERE username = ?
            ORDER BY attempted_at DESC LIMIT 5
        """, (user["username"],)).fetchall()

    return render_template("dashboard.html", user=user, recent=recent)


# ── Setup 2FA ─────────────────────────────────
@app.route("/setup-2fa", methods=["GET", "POST"])
def setup_2fa():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    # Generate new secret if not already set
    secret = user["totp_secret"] or pyotp.random_base32()
    if not user["totp_secret"]:
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user_id)
            )

    totp     = pyotp.TOTP(secret)
    otp_uri  = totp.provisioning_uri(name=user["email"], issuer_name="SecureAuth")

    # Build QR code as embedded base64 image
    img     = qrcode.make(otp_uri)
    buf     = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64  = base64.b64encode(buf.getvalue()).decode()

    errors = {}
    if request.method == "POST":
        code  = request.form.get("code", "").strip()
        totp2 = pyotp.TOTP(secret)
        if totp2.verify(code, valid_window=1):
            with get_db() as conn:
                conn.execute(
                    "UPDATE users SET totp_enabled = 1 WHERE id = ?", (user_id,)
                )
            flash("Two-Factor Authentication enabled successfully!", "success")
            return redirect(url_for("dashboard"))
        else:
            errors["code"] = "Invalid code. Please scan the QR code again and try."

    return render_template("setup_2fa.html", qr_b64=qr_b64, secret=secret,
                           errors=errors, enabled=bool(user["totp_enabled"]))


# ── Disable 2FA ───────────────────────────────
@app.route("/disable-2fa", methods=["POST"])
def disable_2fa():
    if "user_id" not in session:
        abort(403)
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?",
            (session["user_id"],)
        )
    flash("Two-Factor Authentication has been disabled.", "info")
    return redirect(url_for("dashboard"))


# ── Logout ────────────────────────────────────
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


# ── Health (API) ──────────────────────────────
@app.route("/api/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(debug=True, port=5000)
