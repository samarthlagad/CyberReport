import getpass
import sqlite3
from datetime import datetime
from pathlib import Path
from werkzeug.security import generate_password_hash

DB = Path(__file__).resolve().parent / "cyberreport.db"

def now():
    return datetime.now().isoformat(sep=" ", timespec="seconds")

def ensure_users_table(c):
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Analyst',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT
        )
    """)

def main():
    print("===== CyberReport Admin Setup =====\n")
    username = input("Enter admin username: ").strip()
    email = input("Enter admin email: ").strip()
    password = getpass.getpass("Enter admin password: ")
    confirm = getpass.getpass("Confirm admin password: ")

    if not username or not email or not password:
        print("\nError: All fields are required.")
        return

    if password != confirm:
        print("\nError: Passwords do not match.")
        return

    password_hash = generate_password_hash(password)

    with sqlite3.connect(DB) as c:
        ensure_users_table(c)
        try:
            c.execute("""
                INSERT INTO users (username, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 'Admin', 1, ?)
            """, (username, email, password_hash, now()))
            print("\nAdmin account created successfully.")
            print(f"Username: {username}")
            print("Role: Admin")
        except sqlite3.IntegrityError:
            print("\nError: A user with that username or email already exists.")

if __name__ == "__main__":
    main()
