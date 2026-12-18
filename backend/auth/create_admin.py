import re
import getpass

from app import db, init, now
from auth.security import hash_password


def create_admin():
    init()

    print("\n===== CyberReport Admin Setup =====\n")

    username = input("Enter admin username: ").strip().lower()
    email = input("Enter admin email: ").strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,30}", username):
        print("Invalid username. Use 3-30 letters, numbers, dots, underscores or hyphens.")
        return

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        print("Invalid email address.")
        return

    password = getpass.getpass("Enter admin password: ")
    confirm = getpass.getpass("Confirm admin password: ")

    if password != confirm:
        print("Passwords do not match.")
        return

    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return

    with db() as c:
        existing = c.execute("""
            SELECT id FROM users
            WHERE username = ? OR email = ?
        """, (username, email)).fetchone()

        if existing:
            print("A user with this username or email already exists.")
            return

        c.execute("""
            INSERT INTO users (
                username,
                email,
                password_hash,
                role,
                is_active,
                created_at
            )
            VALUES (?, ?, ?, 'Admin', 1, ?)
        """, (
            username,
            email,
            hash_password(password),
            now()
        ))

    print("\nAdmin account created successfully.")
    print("Username:", username)
    print("Role: Admin")


if __name__ == "__main__":
    create_admin()