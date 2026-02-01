"""
analyzer.py
-----------
This is the BRAIN of our security scanner.
It reads Python code line-by-line and checks every line
against known vulnerability patterns using regex (Regular Expressions).

How regex works (simple explanation):
    re.search(r'password\s*=\s*["\']', line)
    - r''        -> raw string (backslashes are literal)
    - password   -> looks for the word "password"
    - \\s*       -> zero or more spaces
    - =          -> an equals sign
    - ["\']      -> a quote character (either " or ')
"""

import re
from typing import List, Dict


# ---------------------------------------------------------------------------
# SEVERITY DEFINITIONS
# ---------------------------------------------------------------------------
# These are the possible severity levels, from most dangerous to least.
# We use them to sort and color-code findings in the web app.
# ---------------------------------------------------------------------------
SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# How many points each severity costs out of 100
SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH":     10,
    "MEDIUM":   5,
    "LOW":      2,
    "INFO":     0,
}


# ---------------------------------------------------------------------------
# VULNERABILITY PATTERNS
# ---------------------------------------------------------------------------
# Each entry is a tuple: (regex_pattern, title, severity, explanation, fix)
# The analyzer loops through EVERY line of code and tests it against
# every pattern here.  When a match is found → a "finding" is created.
# ---------------------------------------------------------------------------
PATTERNS = [
    # ── HARDCODED SECRETS ─────────────────────────────────────────────
    (
        r'(password|pwd|passwd)\s*=\s*["\'].+["\']',
        "Hardcoded Password",
        "CRITICAL",
        "A password is written directly in the code. Anyone who sees this file — a teammate, a hacker, or a log file — knows the password immediately.",
        'Use an environment variable:\n    password = os.getenv("DB_PASSWORD")\nThen set it in your shell:\n    Windows → set DB_PASSWORD=mysecret\n    Linux  → export DB_PASSWORD=mysecret',
        "CWE-798",
    ),
    (
        r'(api[_\-]?key|apikey)\s*=\s*["\'].+["\']',
        "Hardcoded API Key",
        "CRITICAL",
        "An API key is written directly in code. If this code is shared or pushed to GitHub, the key is exposed and attackers can use your account.",
        'Move it to an environment variable:\n    api_key = os.getenv("MY_API_KEY")',
        "CWE-798",
    ),
    (
        r'(secret|token|auth_token)\s*=\s*["\'].+["\']',
        "Hardcoded Secret / Token",
        "CRITICAL",
        "A secret token is visible in plain text in the code. Tokens grant access — exposing them is like handing your house key to a stranger.",
        'Use environment variables:\n    token = os.getenv("AUTH_TOKEN")',
        "CWE-798",
    ),

    # ── SQL INJECTION ─────────────────────────────────────────────────
    (
        r'(SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*(\+|\.format\(|f["\'])',
        "SQL Injection Risk",
        "CRITICAL",
        "User input is being mixed into an SQL query using string concatenation (+) or formatting. An attacker can type special characters to read, change, or delete your entire database.\n\nExample attack input: ' OR '1'='1",
        'Use parameterized queries:\n    # BAD:  cursor.execute("SELECT * FROM users WHERE id=" + uid)\n    # GOOD: cursor.execute("SELECT * FROM users WHERE id=?", (uid,))',
        "CWE-89",
    ),
    (
        r'cursor\.execute\(\s*["\'].*\+',
        "SQL Injection in cursor.execute()",
        "CRITICAL",
        "String concatenation detected inside cursor.execute(). This lets attackers inject malicious SQL commands.",
        'Use parameterized queries:\n    cursor.execute("SELECT * FROM users WHERE id=?", (user_id,))',
        "CWE-89",
    ),

    # ── COMMAND INJECTION ─────────────────────────────────────────────
    (
        r'os\.system\(',
        "Dangerous: os.system()",
        "CRITICAL",
        "os.system() runs whatever string you give it as a shell command. If that string contains user input, an attacker can execute ANY command on your server — delete files, install malware, etc.",
        'Use subprocess with a list (not a string):\n    subprocess.run(["ls", "-la"])   # SAFE\n    # Never: os.system(user_input)',
        "CWE-78",
    ),
    (
        r'\beval\s*\(',
        "Dangerous: eval()",
        "CRITICAL",
        "eval() executes any Python expression passed to it. If an attacker controls the input, they can run arbitrary code on your machine.",
        'Remove eval() entirely. If you need math expressions, use a safe parser or whitelist allowed operations.',
        "CWE-94",
    ),
    (
        r'\bexec\s*\(',
        "Dangerous: exec()",
        "CRITICAL",
        "exec() executes any Python code passed as a string. This is even more dangerous than eval() — it can do anything.",
        'Remove exec(). Refactor your code so the logic is written directly instead of generated as a string.',
        "CWE-94",
    ),

    # ── PATH TRAVERSAL ────────────────────────────────────────────────
    (
        r'open\(\s*[^)]*(\+|\.format\(|f["\'])',
        "Path Traversal Risk",
        "HIGH",
        "A file is being opened using a path that is built from variables or user input. An attacker could use '../../../etc/passwd' to read sensitive system files.",
        'Sanitize the path:\n    import os\n    safe_name = os.path.basename(user_input)  # strips directory parts\n    safe_path = os.path.join("/uploads", safe_name)',
        "CWE-22",
    ),

    # ── WEAK CRYPTOGRAPHY ─────────────────────────────────────────────
    (
        r'hashlib\.(md5|sha1)\s*\(',
        "Weak Hash Algorithm",
        "HIGH",
        "MD5 and SHA1 are broken — modern computers can generate collisions (two different inputs that produce the same hash) in seconds. Never use them for passwords or security tokens.",
        'Use SHA-256 or stronger:\n    hashlib.sha256(data.encode()).hexdigest()\nFor passwords specifically, use bcrypt or argon2.',
        "CWE-327",
    ),
    (
        r'random\.(random|randint|choice|shuffle)\s*\(',
        "Insecure Randomness",
        "HIGH",
        "The random module is NOT cryptographically secure. Its output can be predicted if an attacker knows the seed. Never use it for passwords, tokens, or session IDs.",
        'Use the secrets module for security-sensitive values:\n    import secrets\n    token = secrets.token_hex(32)',
        "CWE-338",
    ),

    # ── DANGEROUS DESERIALIZATION ─────────────────────────────────────
    (
        r'pickle\.(loads?|load)\s*\(',
        "Insecure Deserialization (pickle)",
        "CRITICAL",
        "pickle.load/loads can execute arbitrary Python code hidden inside the serialized data. If an attacker controls the input, they own your server.",
        'Use JSON instead:\n    import json\n    data = json.loads(safe_string)\nIf you must use pickle, NEVER unpickle data from untrusted sources.',
        "CWE-502",
    ),
    (
        r'yaml\.load\(\s*[^,)]*\)',           # yaml.load without Loader
        "Insecure YAML Loading",
        "HIGH",
        "yaml.load() without a safe Loader can execute arbitrary Python code embedded in the YAML.",
        'Always use safe_load:\n    data = yaml.safe_load(text)',
        "CWE-502",
    ),

    # ── MISSING INPUT VALIDATION ──────────────────────────────────────
    (
        r'^\s*\w+\s*=\s*input\(',
        "Unvalidated User Input",
        "MEDIUM",
        "User input is stored directly without any validation or sanitization. Even if this specific line is safe, unvalidated input flowing through your app often leads to vulnerabilities downstream.",
        'Add validation right after input():\n    raw = input("Enter value: ")\n    if not raw.isalnum():\n        raise ValueError("Invalid input")',
        "CWE-20",
    ),

    # ── DEBUG / INFORMATION LEAKAGE ───────────────────────────────────
    (
        r'debug\s*=\s*True',
        "Debug Mode Enabled",
        "MEDIUM",
        "Debug mode exposes detailed error messages, stack traces, and sometimes source code to anyone who triggers an error — including attackers.",
        'Set debug=False in production:\n    app.run(debug=False)',
        "CWE-94",
    ),
]


# ---------------------------------------------------------------------------
# MAIN ANALYZER CLASS
# ---------------------------------------------------------------------------
class SecurityAnalyzer:
    """
    Reads code text, runs every pattern against every line,
    and returns a structured list of findings.
    """

    def __init__(self):
        # Pre-compile all regex patterns for speed.
        # Compiling once is much faster than compiling on every check.
        self.compiled = []
        for (pattern, title, severity, explanation, fix, cwe) in PATTERNS:
            self.compiled.append((
                re.compile(pattern, re.IGNORECASE),
                title, severity, explanation, fix, cwe
            ))

    # ------------------------------------------------------------------
    def analyze(self, code_text: str) -> List[Dict]:
        """
        Main entry-point.  Loops through every line of code and
        tests it against every compiled pattern.

        Returns a list of finding dictionaries, sorted by severity
        (CRITICAL first).
        """
        findings: List[Dict] = []
        lines = code_text.split("\n")

        for line_number, line in enumerate(lines, start=1):
            # Skip blank lines and pure comments — nothing to check
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            for (regex, title, severity, explanation, fix, cwe) in self.compiled:
                if regex.search(line):
                    findings.append({
                        "line":        line_number,
                        "severity":    severity,
                        "title":       title,
                        "code":        stripped,
                        "explanation": explanation,
                        "fix":         fix,
                        "cwe":         cwe,
                    })
                    # One finding per line per pattern is enough
                    break

        # Sort: CRITICAL → HIGH → MEDIUM → LOW → INFO
        findings.sort(key=lambda f: SEVERITY_LEVELS.index(f["severity"]))
        return findings

    # ------------------------------------------------------------------
    @staticmethod
    def calculate_score(findings: List[Dict]) -> int:
        """
        Security score from 0 – 100.
        Start at 100, subtract penalty for every finding.
        Floor is 0 (can never go negative).
        """
        total_penalty = sum(SEVERITY_PENALTY.get(f["severity"], 0) for f in findings)
        return max(0, 100 - total_penalty)

    # ------------------------------------------------------------------
    @staticmethod
    def severity_counts(findings: List[Dict]) -> Dict[str, int]:
        """Return a dict like { 'CRITICAL': 3, 'HIGH': 1, ... }"""
        counts = {s: 0 for s in SEVERITY_LEVELS}
        for f in findings:
            counts[f["severity"]] += 1
        return counts
