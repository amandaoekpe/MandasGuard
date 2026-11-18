import os
import resend
import re
import secrets
from datetime import datetime, timedelta
from flask import Flask, render_template, request, session, redirect, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg2
from psycopg2.extras import RealDictCursor
import time

app = Flask(__name__)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

SESSION_TIMEOUT = 15 * 60

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "PASTE-YOUR-GENERATED-KEY-HERE"
)

DATABASE_URL = os.environ.get("DATABASE_URL")

csrf = CSRFProtect(app)


# =========================
# EMAIL
# =========================

def send_reset_email(to_email, reset_link):
    resend.api_key = os.environ.get("RESEND_API_KEY")

    resend.Emails.send({
        "from": "MandasGuard <onboarding@resend.dev>",
        "to": [to_email],
        "subject": "MandasGuard Password Reset",
        "text": f"""
Hello,

We received a request to reset your MandasGuard password.

Click the link below to create a new password:

{reset_link}

This link will expire in 15 minutes.

If you did not request a password reset, you can safely ignore this email.

MandasGuard Security Team
"""
    })

def send_mfa_code(to_email, code):
    import smtplib
    from email.message import EmailMessage

    email_address = os.environ.get("EMAIL_ADDRESS")
    app_password = os.environ.get("EMAIL_APP_PASSWORD")

    if not email_address or not app_password:
        raise ValueError("Gmail email settings are missing.")

    msg = EmailMessage()
    msg["Subject"] = "MandasGuard Verification Code"
    msg["From"] = f"MandasGuard <{email_address}>"
    msg["To"] = to_email

    msg.set_content(f"""
Hello,

Your MandasGuard verification code is:

{code}

This code will expire in 5 minutes.

If you did not attempt to log in, please secure your account.

MandasGuard Security Team
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(email_address, app_password.replace(" ", ""))
        server.send_message(msg)
        
# =========================
# DATABASE
# =========================

def get_db():
    conn = psycopg2.connect(DATABASE_URL)
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked INTEGER DEFAULT 0,
            locked_until TEXT,
            email TEXT UNIQUE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            success INTEGER NOT NULL,
            attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            token TEXT UNIQUE NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            event TEXT NOT NULL,
            event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mfa_codes (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0
        )
    """)

    conn.commit()
    cursor.close()
    conn.close()


# =========================
# SESSION TIMEOUT
# =========================

@app.before_request
def check_session_timeout():

    if "user_id" in session:

        last_activity = session.get("last_activity")

        if last_activity and time.time() - last_activity > SESSION_TIMEOUT:
            session.clear()
            return redirect(url_for("login"))

        session["last_activity"] = time.time()


# =========================
# HOME
# =========================

@app.route("/")
def home():
    return render_template("index.html")


# =========================
# REGISTER
# =========================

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

        conn = get_db()

        try:

            with conn.cursor(cursor_factory=RealDictCursor) as cursor:

                existing_email = cursor.execute(
                    "SELECT * FROM users WHERE email = %s",
                    (email,)
                )

                existing_email = cursor.fetchone()

                if existing_email:
                    conn.close()
                    return "Email already exists."

                cursor.execute(
                    """
                    SELECT * FROM users
                    WHERE username = %s
                    """,
                    (username,)
                )

                existing_username = cursor.fetchone()

                if existing_username:
                    conn.close()
                    return "Username already exists."

                cursor.execute(
                    """
                    INSERT INTO users
                    (username, email, password_hash)
                    VALUES (%s, %s, %s)
                    """,
                    (username, email, password_hash)
                )

                conn.commit()

        except Exception:
            conn.rollback()
            conn.close()
            return "Unable to create account. Please try again."

        conn.close()

        return redirect(url_for("login"))

    return render_template("register.html")


# =========================
# LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()

        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute(
                "SELECT * FROM users WHERE username = %s",
                (username,)
            )

            user = cursor.fetchone()

            if user is None:
                conn.close()
                error = "Invalid username or password."
                return render_template("login.html", error=error)

            # Check temporary account lock
            if user["locked"]:

                if user["locked_until"]:

                    locked_until = datetime.fromisoformat(
                        user["locked_until"]
                    )

                    if datetime.utcnow() >= locked_until:

                        cursor.execute("""
                            UPDATE users
                            SET locked = 0,
                                failed_attempts = 0,
                                locked_until = NULL
                            WHERE username = %s
                        """, (username,))

                        conn.commit()

                        cursor.execute(
                            "SELECT * FROM users WHERE username = %s",
                            (username,)
                        )

                        user = cursor.fetchone()

                    else:

                        conn.close()

                        error = "Account is temporarily locked. Try again later."

                        return render_template(
                            "login.html",
                            error=error
                        )

                else:

                    conn.close()

                    error = "Account is locked."

                    return render_template(
                        "login.html",
                        error=error
                    )

            # Correct password
            if check_password_hash(
                user["password_hash"],
                password
            ):

                cursor.execute(
                    """
                    INSERT INTO login_attempts
                    (username, success)
                    VALUES (%s, %s)
                    """,
                    (username, 1)
                )

                cursor.execute(
                    """
                    INSERT INTO security_events
                    (username, event)
                    VALUES (%s, %s)
                    """,
                    (username, "Successful login")
                )

                cursor.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0
                    WHERE username = %s
                    """,
                    (username,)
                )

                code = str(secrets.randbelow(900000) + 100000)

                expires_at = datetime.utcnow() + timedelta(minutes=5)

                cursor.execute(
                    """
                    INSERT INTO mfa_codes
                    (username, code, expires_at)
                    VALUES (%s, %s, %s)
                    """,
                    (
                        username,
                        code,
                        expires_at.isoformat()
                    )
                )

                conn.commit()
                conn.close()

                send_mfa_code(user["email"], code)

                session["mfa_username"] = username
                session["mfa_user_id"] = user["id"]

                return redirect(url_for("verify_mfa"))

            # Wrong password
            failed_attempts = user["failed_attempts"] + 1

            cursor.execute(
                """
                INSERT INTO login_attempts
                (username, success)
                VALUES (%s, %s)
                """,
                (username, 0)
            )

            cursor.execute(
                """
                INSERT INTO security_events
                (username, event)
                VALUES (%s, %s)
                """,
                (username, "Failed login attempt")
            )

            if failed_attempts >= 5:

                locked_until = datetime.utcnow() + timedelta(minutes=15)

                cursor.execute("""
                    UPDATE users
                    SET failed_attempts = %s,
                        locked = 1,
                        locked_until = %s
                    WHERE username = %s
                """, (
                    failed_attempts,
                    locked_until.isoformat(),
                    username
                ))

                cursor.execute(
                    """
                    INSERT INTO security_events
                    (username, event)
                    VALUES (%s, %s)
                    """,
                    (
                        username,
                        "Account locked after 5 failed attempts"
                    )
                )

                conn.commit()
                conn.close()

                error = (
                    "Account locked for 15 minutes "
                    "due to multiple failed attempts."
                )

                return render_template(
                    "login.html",
                    error=error
                )

            cursor.execute(
                """
                UPDATE users
                SET failed_attempts = %s
                WHERE username = %s
                """,
                (failed_attempts, username)
            )

            conn.commit()
            conn.close()

            remaining = 5 - failed_attempts

            error = (
                f"Invalid password. {remaining} "
                f"attempt{'s' if remaining != 1 else ''} remaining."
            )

            return render_template(
                "login.html",
                error=error
            )

    return render_template("login.html")


# =========================
# DASHBOARD
# =========================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=session["username"]
    )


# =========================
# SECURITY DASHBOARD
# =========================

@app.route("/security")
def security():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    with conn.cursor(cursor_factory=RealDictCursor) as cursor:

        cursor.execute(
            """
            SELECT username, failed_attempts, locked
            FROM users
            WHERE id = %s
            """,
            (session["user_id"],)
        )

        user = cursor.fetchone()

        cursor.execute("""
            SELECT username, success, attempt_time
            FROM login_attempts
            WHERE username = %s
            ORDER BY attempt_time DESC
            LIMIT 20
        """, (session["username"],))

        attempts = cursor.fetchall()

        cursor.execute("""
            SELECT event, event_time
            FROM security_events
            WHERE username = %s
            ORDER BY event_time DESC
            LIMIT 20
        """, (session["username"],))

        security_events = cursor.fetchall()

        cursor.execute("""
            SELECT COUNT(*) AS count
            FROM login_attempts
            WHERE username = %s AND success = 1
        """, (session["username"],))

        successful_logins = cursor.fetchone()["count"]

        cursor.execute("""
            SELECT COUNT(*) AS count
            FROM login_attempts
            WHERE username = %s AND success = 0
        """, (session["username"],))

        failed_logins = cursor.fetchone()["count"]

    conn.close()

    return render_template(
        "security.html",
        user=user,
        attempts=attempts,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        security_events=security_events
    )


# =========================
# CHANGE PASSWORD
# =========================

@app.route("/change-password", methods=["GET", "POST"])
def change_password():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":

        current_password = request.form["current_password"]
        new_password = request.form["new_password"]
        confirm_password = request.form["confirm_password"]

        conn = get_db()

        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute(
                "SELECT * FROM users WHERE id = %s",
                (session["user_id"],)
            )

            user = cursor.fetchone()

            if not check_password_hash(
                user["password_hash"],
                current_password
            ):
                conn.close()
                return "Current password is incorrect."

            if new_password == current_password:
                conn.close()
                return (
                    "New password must be different "
                    "from your current password."
                )

            if len(new_password) < 8:
                conn.close()
                return "New password must be at least 8 characters."

            if not re.search(r"[A-Z]", new_password):
                conn.close()
                return (
                    "Password must contain at least "
                    "one uppercase letter."
                )

            if not re.search(r"[a-z]", new_password):
                conn.close()
                return (
                    "Password must contain at least "
                    "one lowercase letter."
                )

            if not re.search(r"\d", new_password):
                conn.close()
                return (
                    "Password must contain at least one number."
                )

            if not re.search(r"[^\w\s]", new_password):
                conn.close()
                return (
                    "Password must contain at least "
                    "one special character."
                )

            if new_password != confirm_password:
                conn.close()
                return "New passwords do not match."

            new_hash = generate_password_hash(new_password)

            cursor.execute(
                """
                UPDATE users
                SET password_hash = %s
                WHERE id = %s
                """,
                (new_hash, session["user_id"])
            )

            cursor.execute(
                """
                INSERT INTO security_events
                (username, event)
                VALUES (%s, %s)
                """,
                (
                    session["username"],
                    "Password changed"
                )
            )

            conn.commit()

        conn.close()

        return "Password changed successfully!"

    return render_template("change_password.html")


# =========================
# FORGOT PASSWORD
# =========================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form["email"].strip().lower()

        conn = get_db()

        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute(
                "SELECT * FROM users WHERE email = %s",
                (email,)
            )

            user = cursor.fetchone()

            if user is None:

                conn.close()

                return render_template(
                    "forgot_password.html",
                    message=(
                        "If that email is registered, "
                        "a reset link has been sent."
                    )
                )

            token = secrets.token_urlsafe(32)

            expires_at = (
                datetime.utcnow() +
                timedelta(minutes=15)
            )

            cursor.execute(
                """
                INSERT INTO password_resets
                (username, token, expires_at)
                VALUES (%s, %s, %s)
                """,
                (
                    user["username"],
                    token,
                    expires_at.isoformat()
                )
            )

            conn.commit()

        conn.close()

        reset_link = url_for(
            "reset_password",
            token=token,
            _external=True
        )

        send_reset_email(
            email,
            reset_link
        )

        return render_template(
            "forgot_password.html",
            message="Password reset link sent to your email."
        )

    return render_template("forgot_password.html")


# =========================
# RESET PASSWORD
# =========================

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    conn = get_db()

    with conn.cursor(cursor_factory=RealDictCursor) as cursor:

        cursor.execute(
            """
            SELECT *
            FROM password_resets
            WHERE token = %s AND used = 0
            """,
            (token,)
        )

        reset = cursor.fetchone()

        if reset is None:
            conn.close()
            return "Invalid or already used reset link."

        expires_at = datetime.fromisoformat(
            reset["expires_at"]
        )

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
                return (
                    "Password must contain at least "
                    "one uppercase letter."
                )

            if not re.search(r"[a-z]", new_password):
                conn.close()
                return (
                    "Password must contain at least "
                    "one lowercase letter."
                )

            if not re.search(r"\d", new_password):
                conn.close()
                return (
                    "Password must contain at least one number."
                )

            if not re.search(r"[^\w\s]", new_password):
                conn.close()
                return (
                    "Password must contain at least "
                    "one special character."
                )

            password_hash = generate_password_hash(
                new_password
            )

            cursor.execute(
                """
                UPDATE users
                SET password_hash = %s
                WHERE username = %s
                """,
                (
                    password_hash,
                    reset["username"]
                )
            )

            cursor.execute(
                """
                INSERT INTO security_events
                (username, event)
                VALUES (%s, %s)
                """,
                (
                    reset["username"],
                    "Password reset"
                )
            )

            cursor.execute(
                """
                UPDATE password_resets
                SET used = 1
                WHERE token = %s
                """,
                (token,)
            )

            conn.commit()
            conn.close()

            return redirect(url_for("login"))

    conn.close()

    return render_template("reset_password.html")

# =========================
# MFA VERIFICATION
# =========================

@app.route("/verify-mfa", methods=["GET", "POST"])
def verify_mfa():

    if "mfa_username" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":

        code = request.form["code"].strip()

        conn = get_db()

        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute(
                """
                SELECT *
                FROM mfa_codes
                WHERE username = %s
                AND code = %s
                AND used = 0
                ORDER BY id DESC
                LIMIT 1
                """,
                (
                    session["mfa_username"],
                    code
                )
            )

            mfa = cursor.fetchone()

            if mfa is None:
                conn.close()
                return render_template(
                    "verify_mfa.html",
                    error="Invalid verification code."
                )

            expires_at = datetime.fromisoformat(
                mfa["expires_at"]
            )

            if datetime.utcnow() > expires_at:
                conn.close()
                return render_template(
                    "verify_mfa.html",
                    error="Verification code has expired."
                )

            cursor.execute(
                """
                UPDATE mfa_codes
                SET used = 1
                WHERE id = %s
                """,
                (mfa["id"],)
            )

            cursor.execute(
                """
                INSERT INTO security_events
                (username, event)
                VALUES (%s, %s)
                """,
                (
                    session["mfa_username"],
                    "MFA verification successful"
                )
            )

            conn.commit()

        conn.close()

        session["user_id"] = session.pop("mfa_user_id")
        session["username"] = session.pop("mfa_username")
        session["last_activity"] = time.time()

        return redirect(url_for("dashboard"))

    return render_template("verify_mfa.html")

# =========================
# LOGOUT
# =========================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# =========================
# START APPLICATION
# =========================

init_db()


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
