# 🔑 Secrets Scanner

A tool for detecting leaked API keys, passwords and tokens in source code.  
Inspired by TruffleHog/GitLeaks — but built from scratch!

## What can it find?

| Secret type | Example |
|---|---|
| AWS Access Key | `AKIAIOSFODNN7EXAMPLE` |
| GitHub Token | `ghp_xxxxxxxxxxxxxxxxxxxx` |
| Google API Key | `AIzaSyXXXXXXXXXXXXX` |
| Hardcoded Password | `password = "12345"` |
| Secret Key | `secret_key = "abc123"` |
| Private Key | `-----BEGIN RSA PRIVATE KEY-----` |
| Slack Token | `xoxb-xxxx-xxxx` |
| Stripe Key | `sk_live_xxxxxxxxxxxx` |

## Installation

Python 3.7+ includes all required modules. No additional installation needed!

## Usage

```bash
# Scan the current folder
python scanner.py

# Scan a specific project folder
python scanner.py /path/to/your/project

# Examples:
python scanner.py ~/my-project
python scanner.py C:\Users\User\Documents\project
```

## Output

The scanner reports:
- 📁 File where the secret was found
- 📍 Line number
- 🔑 Type of secret
- 💾 JSON report saved as `secrets_report.json`

## Testing

```bash
# Create test files with fake "secrets"
python create_test_files.py

# Run the scanner on the test files
python scanner.py test_project/
```

## Project structure

```
secrets-scanner/
├── scanner.py            # Main scanner
├── create_test_files.py  # For testing
├── README.md             # This file
└── .gitignore            # What NOT to upload to GitHub
```

## ⚠️ Important

Never upload real secrets to GitHub!  
Use `.env` files and add them to `.gitignore`.
