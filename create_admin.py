"""
One-time bootstrap script to create the FIRST admin user in the database.

Run from the project folder:
    python create_admin.py

Important:
- Use this ONLY when the users table is empty.
- The admin must be the first user in the database, so admin must get id = 1.
- After the admin exists, create all other users from the admin dashboard.
"""

import getpass
import sqlite3
import sys

from app import (
    DB_PATH,
    USERNAME_PATTERN,
    NAME_PATTERN,
    ISRAELI_ID_PATTERN,
    CARD_PATTERN,
    VALID_DATE_PATTERN,
    CVC_PATTERN,
    hash_password,
    normalize_card_number,
    init_db,
)


def prompt(label, pattern, error_msg, secret=False):
    while True:
        value = (getpass.getpass(label) if secret else input(label)).strip()

        if not pattern or pattern.fullmatch(value):
            return value

        print("  -> " + error_msg)


def main():
    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # Admin must be the FIRST user in the database.
    # Therefore, we do not allow creating admin if ANY user already exists.
    cur.execute("SELECT COUNT(*) AS n FROM users")
    total_users = cur.fetchone()["n"]

    if total_users > 0:
        print("The database already contains users.")
        print("The admin must be the FIRST user in the database.")
        print("If you need to recreate the admin as id=1, delete database.db and run this script again.")
        conn.close()
        sys.exit(0)

    print("=== Create the FIRST admin user ===")
    print("This admin will be saved in the database as id = 1 and role = admin.\n")

    username = prompt(
        "Username (3-30 chars, letters/digits/_): ",
        USERNAME_PATTERN,
        "Invalid username."
    )

    first_name = prompt(
        "First name (letters only, 2-30): ",
        NAME_PATTERN,
        "Letters only, 2-30 characters."
    )

    last_name = prompt(
        "Last name (letters only, 2-30): ",
        NAME_PATTERN,
        "Letters only, 2-30 characters."
    )

    israeli_id = prompt(
        "Israeli ID (exactly 9 digits): ",
        ISRAELI_ID_PATTERN,
        "Exactly 9 digits required."
    )

    credit_card = prompt(
        "Credit card (16 digits or 4 groups of 4): ",
        CARD_PATTERN,
        "Must be 16 digits, e.g. 1234 5678 9012 3456."
    )

    valid_date = prompt(
        "Valid date (MM/YY, month 01-12): ",
        VALID_DATE_PATTERN,
        "Must be MM/YY, e.g. 12/30."
    )

    cvc = prompt(
        "CVC (exactly 3 digits): ",
        CVC_PATTERN,
        "Exactly 3 digits required."
    )

    while True:
        password = getpass.getpass("Password (cannot be empty): ").strip()
        if password:
            break
        print("  -> Password cannot be empty.")

    try:
        cur.execute(
            """
            INSERT INTO users (
                username, password_hash, role, first_name, last_name,
                israeli_id, credit_card_number, valid_date, cvc
            ) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                hash_password(password),
                first_name,
                last_name,
                israeli_id,
                normalize_card_number(credit_card),
                valid_date,
                cvc,
            ),
        )

        conn.commit()

        print(f"\nAdmin '{username}' created successfully.")
        print("Admin is now the first user in the database.")
        print("Open the web app and log in with that username and password.")

    except sqlite3.IntegrityError:
        print(f"\nError: a user with username '{username}' already exists.")

    finally:
        conn.close()


if __name__ == "__main__":
    main()