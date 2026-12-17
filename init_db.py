# Makes a fresh database with invented test data.   Run: python init_db.py
import os
import secrets
import sqlite3

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()


def init_db(path):
    box = Fernet(os.environ.get("DATA_KEY"))
    password = os.environ.get("DEMO_PASSWORD", "DemoPass123!")

    db = sqlite3.connect(path)
    for table in ("users", "traps", "alerts"):
        db.execute("DROP TABLE IF EXISTS " + table)
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT,"
               " password_hash TEXT)")
    db.execute("CREATE TABLE traps (id INTEGER PRIMARY KEY, user_id INTEGER,"
               " name TEXT, note_encrypted BLOB, secret_key TEXT)")
    db.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, trap_id INTEGER,"
               " seen_at TEXT, ip TEXT, user_agent TEXT)")

    # alice is user 1 with trap 1. bob is user 2 with trap 2.
    for number, name in [(1, "alice"), (2, "bob")]:
        db.execute("INSERT INTO users VALUES (?, ?, ?)",
                   (number, name, generate_password_hash(password)))
        db.execute("INSERT INTO traps VALUES (?, ?, ?, ?, ?)",
                   (number, number, name + " passwords file",
                    box.encrypt(b"Fake file on the shared drive"),
                    secrets.token_urlsafe(16)))
    db.commit()
    db.close()


if __name__ == "__main__":
    path = os.environ.get("DB_PATH", "canarytrap.db")
    init_db(path)
    print(path, "is ready.")
