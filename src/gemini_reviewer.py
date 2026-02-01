"""
gemini_reviewer.py
------------------
This file talks to Google's Gemini AI (completely FREE).

How it works in simple words:
    1. We take the user's code.
    2. We wrap it inside a "prompt" — instructions that tell Gemini
       exactly what we want it to do (find security bugs).
    3. We send the prompt to Google's servers via the API.
    4. Gemini reads the code, thinks, and sends back its analysis.
    5. We return that analysis to the web app so the user can see it.

What is an API?
    API = Application Programming Interface.
    Think of it as a waiter in a restaurant.
    You (your code) tell the waiter what you want (the prompt).
    The waiter goes to the kitchen (Google's servers).
    The kitchen makes the dish (Gemini analyzes your code).
    The waiter brings it back (the response).
"""

import os
from dotenv import load_dotenv

# load_dotenv() reads your .env file and puts the values
# into the environment so os.getenv() can find them.
load_dotenv()


def get_gemini_model():
    """
    Initializes and returns a Gemini model instance.

    Steps:
        1. Read the API key from the .env file.
        2. Configure the google.generativeai library with that key.
        3. Create a model object pointing to 'gemini-pro'.
        4. Return it.

    Returns None + an error message if the key is missing.
    """
    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key or api_key == "GEMINI_API_KEY PASTE IT HERE":
        return None, (
            "⚠️  GEMINI_API_KEY is missing or not set.\n\n"
            "How to fix:\n"
            "  1. Go to https://aistudio.google.com/app/apikey\n"
            "  2. Click 'Create API Key'\n"
            "  3. Copy the key\n"
            "  4. Open your .env file and paste it after GEMINI_API_KEY=\n"
            "  5. Restart the app (Ctrl+C then streamlit run src/app.py)"
        )

    # Import here (not at the top) so the app still loads
    # even if the package is missing — we show a friendly error instead.
    try:
        import google.generativeai as genai
    except ImportError:
        return None, (
            "⚠️  google-generativeai package is not installed.\n\n"
            "Run this in your terminal:\n"
            "    pip install google-generativeai"
        )

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel("gemini-pro")
    return model, None          # model ready, no error


def ai_review(code_text: str) -> dict:
    """
    Send code to Gemini and get back a security review.

    Args:
        code_text: The raw Python source code as a string.

    Returns:
        A dictionary with two keys:
            "success" : bool   – True if Gemini responded, False if error.
            "content" : str    – Either the AI analysis or an error message.
    """
    model, error = get_gemini_model()
    if model is None:
        return {"success": False, "content": error}

    # ------------------------------------------------------------------
    # THE PROMPT
    # ------------------------------------------------------------------
    # This is the most important part.  The prompt tells Gemini:
    #   • What role to play (expert security reviewer)
    #   • What to look for (specific vulnerability types)
    #   • How to format the output (structured sections)
    #   • The actual code to review
    #
    # Better prompts → better, more useful answers.
    # ------------------------------------------------------------------
    prompt = f"""You are an expert Python security reviewer with 10+ years of experience.

Analyze the following Python code for security vulnerabilities and code quality issues.

Check specifically for:
1. Hardcoded passwords, API keys, or secrets
2. SQL injection vulnerabilities
3. Command injection (os.system, eval, exec)
4. Path traversal risks
5. Weak or broken cryptography (MD5, SHA1)
6. Insecure deserialization (pickle, yaml)
7. Missing input validation
8. Any other security best-practice violations

For EACH issue you find, format your response exactly like this:

[SEVERITY] Title
Line ~XX
Problem: explain what is wrong in 1-2 sentences
Fix: show a short code example of how to fix it

After listing all issues, end with:
OVERALL VERDICT: PASS or FAIL
SUMMARY: 1-2 sentence summary of the code's security posture.

If the code has NO issues, say:
OVERALL VERDICT: PASS
SUMMARY: No security issues detected. Code follows best practices.

--- CODE TO REVIEW ---
{code_text}
--- END OF CODE ---

Begin your analysis:"""

    # ------------------------------------------------------------------
    # CALL THE API
    # ------------------------------------------------------------------
    try:
        response = model.generate_content(prompt)
        return {"success": True, "content": response.text}
    except Exception as e:
        # Catch any error (network problem, rate limit, bad key, etc.)
        # and return it as a friendly message.
        return {
            "success": False,
            "content": (
                f"⚠️  Gemini AI error: {e}\n\n"
                "Possible reasons:\n"
                "  • Your API key might be invalid\n"
                "  • You might have hit the rate limit (60 requests/min)\n"
                "  • Check your internet connection\n\n"
                "The pattern-based scan above still works without AI."
            ),
        }
