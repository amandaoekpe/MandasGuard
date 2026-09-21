import os
import smtplib
from email.message import EmailMessage 
import re 
import secrets
from datetime import datetime, timedelta
from flask import Flask, render_template, request, session, redirect, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import time

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

SESSION_TIMEOUT = 15 * 60
app.secret_key = "PASTE-YOUR-GENERATED-KEY-HERE"

EMAIL_ADDRESS = os.environ.get("EMAIL_ADDRESS")
EMAIL_APP_PASSWORD = os.environ.get("EMAIL_APP_PASSWORD")

csrf = CSRFProtect(app)

DATABASE = "mandasguard.db"

def send_reset_email(to_email, reset_link):
    msg = EmailMessage()
    msg["Subject"] = "MandasGuard Password Reset"
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = to_email

    msg.set_content(f"""
Hello,

We received a request to reset your MandasGuard password.

Click the link below to create a new password:

{reset_link}

This link will expire in 15 minutes.

If you did not request a password reset, you can safely ignore this email.

MandasGuard Security Team
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
        smtp.send_message(msg)

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked INTEGER DEFAULT 0,
            locked_until TIMESTAMP
        )
    """)

    try:
        conn.execute("ALTER TABLE users ADD COLUMN locked_until TIMESTAMP")
    except sqlite3.OperationalError:
        pass

    try:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
    except sqlite3.OperationalError:
        pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            success INTEGER NOT NULL,
            attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            token TEXT UNIQUE NOT NULL,
            expires_at TIMESTAMP NOT NULL,
            used INTEGER DEFAULT 0
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            event TEXT NOT NULL,
            event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

@app.before_request
def check_session_timeout():
    if "user_id" in session:
        last_activity = session.get("last_activity")

        if last_activity and time.time() - last_activity > SESSION_TIMEOUT:
            session.clear()
            return redirect(url_for("login"))

        session["last_activity"] = time.time()

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:
            return "Passwords do not match."

        if len(username) < 3:
            return "Username must be at least 3 characters."

        if len(password) < 8:
            return "Password must be at least 8 characters."

        if not re.search(r"[A-Z]", password):
            return "Password must contain at least one uppercase letter."

        if not re.search(r"[a-z]", password):
            return "Password must contain at least one lowercase letter."

        if not re.search(r"\d", password):
            return "Password must contain at least one number."

        if not re.search(r"[^\w\s]", password):
            return "Password must contain at least one special character."

        password_hash = generate_password_hash(password)

        try:
            conn = get_db()

            existing_email = conn.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()

            if existing_email:
                conn.close()
                return "Email already exists."

            conn.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash)
            )

            conn.commit()
            conn.close()

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            return "Username already exists."

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user is None:
            conn.close()
            error = "Invalid username or password."
            return render_template("login.html", error=error)

        # Check temporary account lock
        if user["locked"]:
            if user["locked_until"]:
                locked_until = datetime.fromisoformat(user["locked_until"])

                if datetime.utcnow() >= locked_until:
                    conn.execute("""
                        UPDATE users
                        SET locked = 0,
                            failed_attempts = 0,
                            locked_until = NULL
                        WHERE username = ?
                    """, (username,))

                    conn.commit()

                    user = conn.execute(
                        "SELECT * FROM users WHERE username = ?",
                        (username,)
                    ).fetchone()

                else:
                    conn.close()
                    error = "Account is temporarily locked. Try again later."
                    return render_template("login.html", error=error)

            else:
                conn.close()
                error = "Account is locked."
                return render_template("login.html", error=error)

        # Correct password
        if check_password_hash(user["password_hash"], password):

            conn.execute(
                "INSERT INTO login_attempts (username, success) VALUES (?, ?)",
                (username, 1)
            )

            conn.execute(
                "INSERT INTO security_events (username, event) VALUES (?, ?)",
                (username, "Successful login")
            )

            conn.execute(
                "UPDATE users SET failed_attempts = 0 WHERE username = ?",
                (username,)
            )

            conn.commit()
            conn.close()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["last_activity"] = time.time()

            return redirect(url_for("dashboard"))

        # Wrong password
        failed_attempts = user["failed_attempts"] + 1

        conn.execute(
            "INSERT INTO login_attempts (username, success) VALUES (?, ?)",
            (username, 0)
        )

        conn.execute(
            "INSERT INTO security_events (username, event) VALUES (?, ?)",
            (username, "Failed login attempt")
        )

        if failed_attempts >= 5:

            locked_until = datetime.utcnow() + timedelta(minutes=15)

            conn.execute("""
                UPDATE users
                SET failed_attempts = ?,
                    locked = 1,
                    locked_until = ?
                WHERE username = ?
            """, (failed_attempts, locked_until.isoformat(), username))

            conn.execute(
                "INSERT INTO security_events (username, event) VALUES (?, ?)",
                (username, "Account locked after 5 failed attempts")
            )

            conn.commit()
            conn.close()

            error = "Account locked for 15 minutes due to multiple failed attempts."
            return render_template("login.html", error=error)

        conn.execute(
            "UPDATE users SET failed_attempts = ? WHERE username = ?",
            (failed_attempts, username)
        )

        conn.commit()
        conn.close()

        remaining = 5 - failed_attempts

        error = f"Invalid password. {remaining} attempt{'s' if remaining != 1 else ''} remaining."

        return render_template("login.html", error=error)

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=session["username"]
    )

@app.route("/security")
def security():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    user = conn.execute(
        "SELECT username, failed_attempts, locked FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    attempts = conn.execute("""
        SELECT username, success, attempt_time
        FROM login_attempts
        WHERE username = ?
        ORDER BY attempt_time DESC
        LIMIT 20
    """, (session["username"],)).fetchall()

    security_events = conn.execute("""
    SELECT event, event_time
    FROM security_events
    WHERE username = ?
    ORDER BY event_time DESC
    LIMIT 20
""", (session["username"],)).fetchall()

    successful_logins = conn.execute("""
        SELECT COUNT(*) AS count
        FROM login_attempts
        WHERE username = ? AND success = 1
    """, (session["username"],)).fetchone()["count"]

    failed_logins = conn.execute("""
        SELECT COUNT(*) AS count
        FROM login_attempts
        WHERE username = ? AND success = 0
    """, (session["username"],)).fetchone()["count"]

    conn.close()

    return render_template(
    "security.html",
    user=user,
    attempts=attempts,
    successful_logins=successful_logins,
    failed_logins=failed_logins,
    security_events=security_events
    )

@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        current_password = request.form["current_password"]
        new_password = request.form["new_password"]
        confirm_password = request.form["confirm_password"]

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

        if not check_password_hash(user["password_hash"], current_password):
            conn.close()
            return "Current password is incorrect."

        if new_password == current_password:
            conn.close()
            return "New password must be different from your current password."

        if len(new_password) < 8:
            conn.close()
            return "New password must be at least 8 characters."

        if not re.search(r"[A-Z]", new_password):
            conn.close()
            return "Password must contain at least one uppercase letter."

        if not re.search(r"[a-z]", new_password):
            conn.close()
            return "Password must contain at least one lowercase letter."

        if not re.search(r"\d", new_password):
            conn.close()
            return "Password must contain at least one number."

        if not re.search(r"[^\w\s]", new_password):
            conn.close()
            return "Password must contain at least one special character."

        if new_password != confirm_password:
            conn.close()
            return "New passwords do not match."

        new_hash = generate_password_hash(new_password)

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, session["user_id"])
        )

        conn.execute(
            "INSERT INTO security_events (username, event) VALUES (?, ?)",
            (session["username"], "Password changed")
        )

        conn.commit()
        conn.close()

        return "Password changed successfully!"

    return render_template("change_password.html")

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"].strip().lower()

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if user is None:
            conn.close()
            return render_template(
                "forgot_password.html",
                message="If that email is registered, a reset link has been sent."
            )

        token = secrets.token_urlsafe(32)
        expires_at = datetime.utcnow() + timedelta(minutes=15)

        conn.execute(
            "INSERT INTO password_resets (username, token, expires_at) VALUES (?, ?, ?)",
            (user["username"], token, expires_at.isoformat())
        )

        conn.commit()
        conn.close()

        reset_link = url_for(
            "reset_password",
            token=token,
            _external=True
        )

        send_reset_email(email, reset_link)

        return render_template(
            "forgot_password.html",
            message="Password reset link sent to your email."
        )

    return render_template("forgot_password.html")

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    conn = get_db()

    reset = conn.execute(
        "SELECT * FROM password_resets WHERE token = ? AND used = 0",
        (token,)
    ).fetchone()

    if reset is None:
        conn.close()
        return "Invalid or already used reset link."

    expires_at = datetime.fromisoformat(reset["expires_at"])

    if datetime.utcnow() > expires_at:
        conn.close()
        return "This reset link has expired."

    if request.method == "POST":
        new_password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if new_password != confirm_password:
            conn.close()
            return "Passwords do not match."

        if len(new_password) < 8:
            conn.close()
            return "Password must be at least 8 characters."

        if not re.search(r"[A-Z]", new_password):
            conn.close()
            return "Password must contain at least one uppercase letter."

        if not re.search(r"[a-z]", new_password):
            conn.close()
            return "Password must contain at least one lowercase letter."

        if not re.search(r"\d", new_password):
            conn.close()
            return "Password must contain at least one number."

        if not re.search(r"[^\w\s]", new_password):
            conn.close()
            return "Password must contain at least one special character."

        password_hash = generate_password_hash(new_password)

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (password_hash, reset["username"])
        )

        conn.execute(
            "INSERT INTO security_events (username, event) VALUES (?, ?)",
            (reset["username"], "Password reset")
        )

        conn.execute(
            "UPDATE password_resets SET used = 1 WHERE token = ?",
            (token,)
        )

        conn.commit()
        conn.close()

        return redirect(url_for("login"))

    conn.close()

    return render_template("reset_password.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)