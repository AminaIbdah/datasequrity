"""
Data Security - Classwork 3
===========================

Defense-readiness map:

1. SQL database SQLite is initialized in init_db().
2. Users are stored ONLY in database.db, not hardcoded in this file.
3. Admin must be created first using create_admin.py, so admin gets id = 1.
4. Regex validation is implemented in validate_user_fields().
5. Credit card fields are stored unencrypted in the SQL database as required.
6. Secure login at "/" uses parameterized queries.
7. SQL Injection mitigation demo at "/sql-injection-demo" prevents SQL Injection.
8. Admin dashboard shows all users' full data when logged in as admin.

Classwork 3 mitigation:
- Input validation blocks dangerous SQL characters and keywords.
- Parameterized queries prevent user input from becoming SQL code.
"""

from flask import Flask, render_template, request, redirect, url_for, flash, session
import sqlite3
import hashlib
import os
import re

app = Flask(__name__)
app.secret_key = "my_engineering_security_key"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")


# -----------------------------------------------------------------------------
# REGEX VALIDATION PATTERNS
# -----------------------------------------------------------------------------
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")
NAME_PATTERN = re.compile(r"^[A-Za-z]{2,30}$")
ISRAELI_ID_PATTERN = re.compile(r"^\d{9}$")
CARD_PATTERN = re.compile(r"^\d{4}(?: ?\d{4}){3}$")
VALID_DATE_PATTERN = re.compile(r"^(0[1-9]|1[0-2])\/\d{2}$")
CVC_PATTERN = re.compile(r"^\d{3}$")


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def normalize_card_number(card_number):
    return card_number.replace(" ", "")


def has_sql_injection_pattern(value):
    """
    Classwork 3 mitigation:
    Detect common SQL Injection characters and keywords before executing SQL.

    This is an extra defense layer.
    The main protection is still parameterized queries.
    """
    dangerous_patterns = [
        "'", '"', "--", ";", "/*", "*/",
        " OR ", " AND ", " UNION ", " SELECT ",
        " DROP ", " INSERT ", " UPDATE ", " DELETE ",
        " ALTER ", " CREATE ", " EXEC "
    ]

    upper_value = f" {value.upper()} "

    for pattern in dangerous_patterns:
        if pattern in upper_value:
            return True

    return False


def validate_user_fields(user_data, validate_password=True):
    """Run regex validation rules. Returns a list of error strings."""
    errors = []

    username = user_data.get("username", "").strip()
    first_name = user_data.get("first_name", "").strip()
    last_name = user_data.get("last_name", "").strip()
    israeli_id = user_data.get("israeli_id", "").strip()
    credit_card_number = user_data.get("credit_card_number", "").strip()
    valid_date = user_data.get("valid_date", "").strip()
    cvc = user_data.get("cvc", "").strip()
    password = user_data.get("password", "").strip()

    if not USERNAME_PATTERN.fullmatch(username):
        errors.append("Username must be 3-30 characters: letters, numbers, underscore only.")

    if not NAME_PATTERN.fullmatch(first_name):
        errors.append("First name must contain only letters, 2-30 characters.")

    if not NAME_PATTERN.fullmatch(last_name):
        errors.append("Last name must contain only letters, 2-30 characters.")

    if not ISRAELI_ID_PATTERN.fullmatch(israeli_id):
        errors.append("Israeli ID must contain exactly 9 digits.")

    if not CARD_PATTERN.fullmatch(credit_card_number):
        errors.append("Credit card must be 16 digits, for example: 1234 5678 9012 3456.")

    if not VALID_DATE_PATTERN.fullmatch(valid_date):
        errors.append("Valid date must be MM/YY, month 01-12, for example: 12/32.")

    if not CVC_PATTERN.fullmatch(cvc):
        errors.append("CVC must contain exactly 3 digits.")

    if validate_password and len(password) < 1:
        errors.append("Password must not be empty.")

    return errors


# -----------------------------------------------------------------------------
# DATABASE INITIALIZATION
# -----------------------------------------------------------------------------
def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            israeli_id TEXT NOT NULL,
            credit_card_number TEXT NOT NULL,
            valid_date TEXT NOT NULL,
            cvc TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


# -----------------------------------------------------------------------------
# SECURE LOGIN
# -----------------------------------------------------------------------------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user_in = request.form.get("username", "").strip()
        pass_in = request.form.get("password", "").strip()

        if not user_in or not pass_in:
            flash("Username and password are required.")
            return render_template("login.html")

        # Classwork 3 mitigation: block obvious SQL Injection input.
        if has_sql_injection_pattern(user_in) or has_sql_injection_pattern(pass_in):
            flash("SQL Injection attempt blocked. Dangerous input was detected.")
            return render_template("login.html")

        conn = get_connection()
        cursor = conn.cursor()

        # Secure parameterized query.
        cursor.execute(
            """
            SELECT id, username, password_hash, role
            FROM users
            WHERE username = ?
            """,
            (user_in,),
        )

        row = cursor.fetchone()
        conn.close()

        if not row:
            flash("Username not found.")
            return render_template("login.html")

        if row["password_hash"] != hash_password(pass_in):
            flash("Incorrect password.")
            return render_template("login.html")

        session["user_id"] = row["id"]
        session["username"] = row["username"]
        session["role"] = row["role"]

        if row["role"] == "admin":
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("user_dashboard"))

    return render_template("login.html")


# -----------------------------------------------------------------------------
# SIGNUP - ADMIN ONLY
# -----------------------------------------------------------------------------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("role") != "admin":
        flash("Access denied: only the admin can create users.")
        return redirect(url_for("login"))

    if request.method == "POST":
        user_data = {
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", "").strip(),
            "first_name": request.form.get("first_name", "").strip(),
            "last_name": request.form.get("last_name", "").strip(),
            "israeli_id": request.form.get("israeli_id", "").strip(),
            "credit_card_number": request.form.get("credit_card_number", "").strip(),
            "valid_date": request.form.get("valid_date", "").strip(),
            "cvc": request.form.get("cvc", "").strip(),
        }

        errors = validate_user_fields(user_data, validate_password=True)

        if errors:
            for error in errors:
                flash(error)
            return render_template("signup.html")

        conn = get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, first_name, last_name,
                    israeli_id, credit_card_number, valid_date, cvc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_data["username"],
                    hash_password(user_data["password"]),
                    "user",
                    user_data["first_name"],
                    user_data["last_name"],
                    user_data["israeli_id"],
                    normalize_card_number(user_data["credit_card_number"]),
                    user_data["valid_date"],
                    user_data["cvc"],
                ),
            )

            conn.commit()
            flash(f"User '{user_data['username']}' created.")
            return redirect(url_for("admin_dashboard"))

        except sqlite3.IntegrityError:
            flash("That username already exists.")
            return render_template("signup.html")

        finally:
            conn.close()

    return render_template("signup.html")


# -----------------------------------------------------------------------------
# FORGOT PASSWORD
# -----------------------------------------------------------------------------
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        user_in = request.form.get("username", "").strip()

        if not user_in:
            flash("Username is required.")
            return render_template("forgot.html")

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT username FROM users WHERE username = ?",
            (user_in,)
        )

        row = cursor.fetchone()
        conn.close()

        if row:
            return redirect(url_for("forgot_link", username=user_in))

        flash("Username was not found.")
        return render_template("forgot.html")

    return render_template("forgot.html")


@app.route("/forgot-link/<username>")
def forgot_link(username):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT username FROM users WHERE username = ?",
        (username,)
    )

    row = cursor.fetchone()
    conn.close()

    if not row:
        flash("Username was not found.")
        return redirect(url_for("forgot"))

    return render_template("forgot_link.html", username=username)


@app.route("/reset-password/<username>", methods=["GET", "POST"])
def reset_password(username):
    if request.method == "POST":
        new_pass = request.form.get("new_password", "").strip()
        confirm_pass = request.form.get("confirm_password", "").strip()

        if not new_pass or not confirm_pass:
            flash("Please fill in both password fields.")
            return render_template("reset_password.html", username=username)

        if len(new_pass) < 6:
            flash("Password must be at least 6 characters long.")
            return render_template("reset_password.html", username=username)

        if new_pass != confirm_pass:
            flash("Passwords do not match.")
            return render_template("reset_password.html", username=username)

        # Classwork 3 mitigation: block SQL-like password input.
        if has_sql_injection_pattern(new_pass):
            flash("Invalid password. SQL-like characters or keywords are not allowed.")
            return render_template("reset_password.html", username=username)

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (hash_password(new_pass), username),
        )

        conn.commit()
        conn.close()

        flash("Password updated successfully. Please login again.")
        return redirect(url_for("login"))

    return render_template("reset_password.html", username=username)


# -----------------------------------------------------------------------------
# ADMIN DASHBOARD
# -----------------------------------------------------------------------------
@app.route("/admin-dashboard")
def admin_dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied: admins only.")
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, username, role, first_name, last_name, israeli_id,
               credit_card_number, valid_date, cvc
        FROM users
        ORDER BY id ASC
        """
    )

    users = cursor.fetchall()
    conn.close()

    return render_template(
        "admin_dashboard.html",
        username=session["username"],
        users=users,
        last_sql_query=session.get("last_sql_query"),
        attack_demo_message=session.get("attack_demo_message"),
    )


# -----------------------------------------------------------------------------
# USER DASHBOARD
# -----------------------------------------------------------------------------
@app.route("/user-dashboard")
def user_dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "user":
        flash("Access denied: standard users only.")
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, username, role, first_name, last_name, israeli_id,
               credit_card_number, valid_date, cvc
        FROM users
        WHERE id = ?
        """,
        (session["user_id"],),
    )

    user = cursor.fetchone()
    conn.close()

    return render_template(
        "user_dashboard.html",
        username=session["username"],
        user=user
    )


# -----------------------------------------------------------------------------
# SQL INJECTION MITIGATION DEMO - CLASSWORK 3
# -----------------------------------------------------------------------------
@app.route("/sql-injection-demo", methods=["GET", "POST"])
def sql_injection_demo():
    query_used = ""
    normal_result = None
    injected_result = None
    blocked_attempt = False

    # Clear old flash messages from previous tests
    session.pop("_flashes", None)

    if request.method == "POST":
        username_in = request.form.get("username", "").strip()
        password_in = request.form.get("password", "").strip()

        # Remove old Classwork 2 attack messages from the session.
        session.pop("last_sql_query", None)
        session.pop("attack_demo_message", None)

        if not username_in or not password_in:
            query_used = ""
            return render_template(
                "sql_injection_demo.html",
                query_used=query_used,
                normal_result=normal_result,
                injected_result=injected_result,
                blocked_attempt=blocked_attempt,
            )

        # Mitigation layer 1:
        # Block dangerous SQL characters or keywords before executing SQL.
        if has_sql_injection_pattern(username_in) or has_sql_injection_pattern(password_in):
            blocked_attempt = True
            query_used = "Blocked before executing SQL query."

            return render_template(
                "sql_injection_demo.html",
                query_used=query_used,
                normal_result=normal_result,
                injected_result=injected_result,
                blocked_attempt=blocked_attempt,
            )

        # Mitigation layer 2:
        # Use parameterized query.
        conn = get_connection()
        cursor = conn.cursor()

        query_used = (
            "SELECT id, username, role FROM users "
            "WHERE username = ? AND password_hash = ?"
        )

        cursor.execute(
            """
            SELECT id, username, role
            FROM users
            WHERE username = ? AND password_hash = ?
            """,
            (username_in, hash_password(password_in)),
        )

        normal_result = cursor.fetchone()
        conn.close()

        if normal_result:
            session["user_id"] = normal_result["id"]
            session["username"] = normal_result["username"]
            session["role"] = normal_result["role"]

            session["attack_demo_message"] = (
                "Classwork 3 mitigation active: login used a parameterized query. "
                "SQL Injection was not possible."
            )

            if normal_result["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("user_dashboard"))

        query_used = "Parameterized query executed. No matching user was found."

    return render_template(
        "sql_injection_demo.html",
        query_used=query_used,
        normal_result=normal_result,
        injected_result=injected_result,
        blocked_attempt=blocked_attempt,
    )

# -----------------------------------------------------------------------------
# LOGOUT
# -----------------------------------------------------------------------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


init_db()


if __name__ == "__main__":
    app.run(debug=True)