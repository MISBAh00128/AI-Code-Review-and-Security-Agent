# 🔒 AI Code Security Scanner

An automated security analysis tool that scans Python code for vulnerabilities using **pattern-based detection** combined with **Google Gemini AI** (free).

---

## 🚀 Quick Start

### 1. Install Python 3.10+
Download from https://www.python.org/downloads/

### 2. Create a virtual environment
```bash
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # Mac / Linux
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Set up your free Gemini API key
1. Go to https://aistudio.google.com/app/apikey
2. Click **Create API Key**
3. Copy the key
4. Create a `.env` file in the project root (copy `.env.example`) and paste your key:
```
GEMINI_API_KEY=AIzaSyXXXXXXXXXXXXXX
```

### 5. Run the app
```bash
streamlit run src/app.py
```
Open your browser → http://localhost:8501

---

## 📁 Project Structure
```
ai-security-agent/
├── src/
│   ├── app.py                # Main web application (Streamlit)
│   ├── analyzer.py           # Pattern-based security scanner
│   └── gemini_reviewer.py    # Google Gemini AI integration
├── tests/
│   ├── vulnerable_code.py    # Sample code WITH security flaws (for testing)
│   └── secure_code.py        # Sample code WITHOUT flaws (for testing)
├── requirements.txt          # Python dependencies
├── .env.example              # Template for your API key
└── README.md                 # This file
```

---

## 🧪 Testing

The `tests/` folder contains two sample files:

| File | Purpose | Expected Result |
|---|---|---|
| `vulnerable_code.py` | Contains 9+ intentional flaws | Scanner should flag everything |
| `secure_code.py` | Written securely | Scanner should find 0 critical issues |

**How to test:**
1. Open the web app
2. Click **🐛 Vulnerable** in the sidebar to load the vulnerable sample
3. Click **Analyze Code** — verify it finds all issues
4. Click **✅ Secure** to load the secure sample
5. Click **Analyze Code** — verify it finds no critical issues

---

## 🛡️ What It Detects

| Vulnerability | Severity | Example |
|---|---|---|
| Hardcoded passwords / API keys | CRITICAL | `password = "admin123"` |
| SQL Injection | CRITICAL | `"SELECT * FROM users WHERE id=" + uid` |
| Command Injection | CRITICAL | `os.system(user_input)` |
| eval() / exec() | CRITICAL | `eval(expression)` |
| Pickle deserialization | CRITICAL | `pickle.loads(data)` |
| Weak hashing (MD5/SHA1) | HIGH | `hashlib.md5(...)` |
| Insecure randomness | HIGH | `random.randint(...)` |
| Path traversal | HIGH | `open("uploads/" + filename)` |
| Missing input validation | MEDIUM | `name = input("Name: ")` |
| Debug mode enabled | MEDIUM | `debug = True` |

---

## 💰 Cost

| Component | Cost |
|---|---|
| Pattern-based scanner | **Free** (runs locally, no API) |
| Google Gemini AI | **Free** (60 requests/min, no credit card) |
| Streamlit hosting | **Free** (runs on your machine) |

**Total cost: $0**

---

## 🎓 Built For

AI Term Project — Artificial Intelligence Course
Idea #9: AI Code Review & Security Agent
