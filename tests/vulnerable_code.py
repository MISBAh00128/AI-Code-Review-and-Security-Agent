"""
vulnerable_code.py
------------------
This file is INTENTIONALLY full of security flaws.
Use it to TEST the scanner — it should flag every issue below.

DO NOT copy any of this code into a real project!
"""

import os
import pickle
import hashlib
import random

# ──────────────────────────────────────────────
# 1. HARDCODED SECRETS  (should be CRITICAL)
# ──────────────────────────────────────────────
password = "SuperSecret123!"
api_key  = "sk-abcd1234567890"
secret   = "my_hidden_token_value"

# ──────────────────────────────────────────────
# 2. SQL INJECTION  (should be CRITICAL)
# ──────────────────────────────────────────────
def login(username):
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    # An attacker types: admin' OR '1'='1' --
    # The query becomes: SELECT * FROM users WHERE name = 'admin' OR '1'='1' --'
    # This returns ALL users!
    return query

# ──────────────────────────────────────────────
# 3. COMMAND INJECTION  (should be CRITICAL)
# ──────────────────────────────────────────────
def run_user_command():
    cmd = input("Enter a command: ")
    os.system(cmd)   # Attacker types: rm -rf /  → deletes everything!

# ──────────────────────────────────────────────
# 4. EVAL / EXEC  (should be CRITICAL)
# ──────────────────────────────────────────────
def calculate(expression):
    return eval(expression)   # Attacker types: __import__('os').system('rm -rf /')

def run_code(code_string):
    exec(code_string)         # Same danger as eval, but worse

# ──────────────────────────────────────────────
# 5. WEAK CRYPTOGRAPHY  (should be HIGH)
# ──────────────────────────────────────────────
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()   # MD5 is broken!

def another_hash(pwd):
    return hashlib.sha1(pwd.encode()).hexdigest()  # SHA1 is also broken!

# ──────────────────────────────────────────────
# 6. INSECURE RANDOMNESS  (should be HIGH)
# ──────────────────────────────────────────────
def generate_token():
    return random.randint(100000, 999999)   # Predictable!

# ──────────────────────────────────────────────
# 7. PICKLE DESERIALIZATION  (should be CRITICAL)
# ──────────────────────────────────────────────
def load_data(raw_bytes):
    return pickle.loads(raw_bytes)   # Can execute ANY code!

# ──────────────────────────────────────────────
# 8. UNVALIDATED INPUT  (should be MEDIUM)
# ──────────────────────────────────────────────
name  = input("Enter your name: ")
email = input("Enter your email: ")
# No validation at all!

# ──────────────────────────────────────────────
# 9. DEBUG MODE ON  (should be MEDIUM)
# ──────────────────────────────────────────────
debug = True   # Exposes stack traces to attackers!
"""
