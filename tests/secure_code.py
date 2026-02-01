"""
secure_code.py
--------------
This file demonstrates SECURE coding practices.
The scanner should find NO critical issues here.
Use it to verify the scanner does NOT produce false positives.
"""

import os
import secrets
import hashlib
import json


# ──────────────────────────────────────────────
# 1. SECRETS FROM ENVIRONMENT (safe!)
# ──────────────────────────────────────────────
DB_PASSWORD = os.getenv("DB_PASSWORD")
API_KEY     = os.getenv("API_KEY")


# ──────────────────────────────────────────────
# 2. PARAMETERIZED SQL QUERY (safe!)
# ──────────────────────────────────────────────
def get_user(username: str):
    """Fetch user using a parameterized query — SQL injection is impossible."""
    query = "SELECT * FROM users WHERE name = ?"
    # The ? is a placeholder.  The database engine fills it in safely.
    cursor.execute(query, (username,))
    return cursor.fetchone()


# ──────────────────────────────────────────────
# 3. STRONG CRYPTOGRAPHY (safe!)
# ──────────────────────────────────────────────
def hash_password(pwd: str) -> str:
    """SHA-256 is strong.  For production use bcrypt or argon2."""
    return hashlib.sha256(pwd.encode()).hexdigest()


# ──────────────────────────────────────────────
# 4. CRYPTOGRAPHICALLY SECURE RANDOM (safe!)
# ──────────────────────────────────────────────
def generate_session_token() -> str:
    """secrets module uses the OS's CSPRNG — unpredictable."""
    return secrets.token_hex(32)


# ──────────────────────────────────────────────
# 5. SAFE DESERIALIZATION (safe!)
# ──────────────────────────────────────────────
def load_config(filepath: str) -> dict:
    """JSON is a data format, not executable code."""
    with open(filepath) as f:
        return json.load(f)


# ──────────────────────────────────────────────
# 6. INPUT VALIDATION (safe!)
# ──────────────────────────────────────────────
def get_username() -> str:
    raw = input("Enter username: ")
    if not raw.isalnum() or len(raw) > 30:
        raise ValueError("Username must be alphanumeric and ≤ 30 chars")
    return raw


# ──────────────────────────────────────────────
# 7. DEBUG OFF (safe!)
# ──────────────────────────────────────────────
debug = False
"""
