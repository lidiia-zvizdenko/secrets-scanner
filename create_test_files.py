"""
Creates test files with fake "secrets" to verify the scanner works.
Run this first, then: python scanner.py test_project/
"""

import os

# Create the test folder
os.makedirs("test_project", exist_ok=True)

# File 1: Python file with a hardcoded password and API key
with open("test_project/config.py", "w") as f:
    f.write('''# App configuration
DATABASE_HOST = "localhost"
DATABASE_PORT = 5432

# BAD! Never do this in real code:
password = "super_secret_123"
api_key = "AIzaSyDummyKeyForTestingOnly123456"

# CORRECT — read from environment variables instead:
# import os
# password = os.environ.get("DB_PASSWORD")
''')

# File 2: .env file with tokens
with open("test_project/.env.example", "w") as f:
    f.write('''# Example .env file
GITHUB_TOKEN=ghp_FakeTokenForTestingPurposes12345
STRIPE_KEY=sk_live_FakeStripeKeyForTesting1234
AWS_ACCESS_KEY=AKIAIOSFODNN7TESTKEY
''')

# File 3: JavaScript file with a hardcoded token
with open("test_project/app.js", "w") as f:
    f.write('''// Frontend app
const config = {
  apiUrl: "https://api.example.com",
  // Never do this!
  token: "xoxb-fake-slack-token-for-testing",
  timeout: 5000
};
''')

# File 4: Clean file — no secrets here
with open("test_project/utils.py", "w") as f:
    f.write('''# Utility functions
def add(a, b):
    """Adds two numbers"""
    return a + b

def greet(name):
    """Returns a greeting"""
    return f"Hello, {name}!"
''')

print("✅ Test files created in folder: test_project/")
print("\nNow run the scanner:")
print("  python scanner.py test_project/")
print("\nExpected result: secrets found in config.py, .env.example and app.js")
print("utils.py should be clean!")
