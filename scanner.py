"""
🔑 Secrets Scanner
Scans code repositories for leaked API keys, passwords, and tokens.
"""

import os       # for working with files and folders
import re       # for pattern matching (regular expressions)
import json     # for saving results in JSON format

# ============================================================
# SEARCH PATTERNS — what exactly are we looking for?
# Each pattern is a "regular expression" (regex)
# Think of it as a very smart search with wildcards
# ============================================================

PATTERNS = {
    # AWS access keys (Amazon Web Services)
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',

    # AWS secret keys
    "AWS Secret Key": r'(?i)aws.{0,20}["\']([A-Za-z0-9/+=]{40})["\']',

    # GitHub tokens
    "GitHub Token": r'ghp_[A-Za-z0-9]{36}',

    # Google API keys
    "Google API Key": r'AIza[0-9A-Za-z\-_]{35}',

    # Passwords hardcoded directly in source code (e.g. password = "12345")
    "Hardcoded Password": r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']',

    # Secret keys hardcoded in source code (e.g. secret_key = "something")
    "Secret Key": r'(?i)(secret[_\-]?key|api[_\-]?key)\s*=\s*["\'][^"\']{8,}["\']',

    # Tokens hardcoded in source code (e.g. token = "something")
    "Token": r'(?i)(token|auth[_\-]?token)\s*=\s*["\'][^"\']{8,}["\']',

    # RSA private keys (used for encryption)
    "Private Key": r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',

    # Slack tokens
    "Slack Token": r'xox[baprs]-[0-9A-Za-z\-]{10,48}',

    # Stripe keys (payment system)
    "Stripe Key": r'sk_live_[0-9a-zA-Z]{24}',
}

# ============================================================
# FILE TYPES TO SCAN
# We skip images and binary files
# ============================================================

SCAN_EXTENSIONS = {
    '.py',    # Python
    '.js',    # JavaScript
    '.ts',    # TypeScript
    '.jsx',   # React
    '.tsx',   # React TypeScript
    '.env',   # environment files (very common place for secrets!)
    '.yml',   # YAML configs
    '.yaml',  # YAML configs
    '.json',  # JSON files
    '.xml',   # XML files
    '.sh',    # bash scripts
    '.rb',    # Ruby
    '.php',   # PHP
    '.go',    # Go
    '.java',  # Java
    '.kt',    # Kotlin
    '.swift', # Swift
    '.txt',   # text files
    '.cfg',   # config files
    '.conf',  # config files
    '.ini',   # config files
    '.toml',  # config files
}

# ============================================================
# FOLDERS TO SKIP
# No point scanning libraries and cache directories
# ============================================================

SKIP_FOLDERS = {
    'node_modules',  # JavaScript dependencies (millions of files)
    '.git',          # git internal folder
    '__pycache__',   # Python cache
    'venv',          # Python virtual environment
    '.env',          # environment folder (not the file!)
    'dist',          # compiled output files
    'build',         # build output folder
    '.idea',         # IDE settings
    '.vscode',       # VS Code settings
}


def scan_file(filepath):
    """
    Scans a single file and returns a list of found secrets.

    filepath — path to the file, e.g. /home/user/project/config.py
    Returns: list of dicts describing each found secret
    """
    findings = []  # store everything we find here

    try:
        # Open the file and read its contents
        # encoding='utf-8' — standard encoding for code files
        # errors='ignore' — skip characters we can't decode
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()  # read all lines of the file

        # Go through each line of the file
        for line_number, line in enumerate(lines, start=1):
            # line_number — line number (starting from 1, not 0)
            # line — the text of the line

            # Check every pattern against this line
            for secret_type, pattern in PATTERNS.items():
                # re.search — searches for the pattern anywhere in the line
                match = re.search(pattern, line)

                if match:  # found a match!
                    findings.append({
                        'type': secret_type,           # type of secret
                        'file': filepath,              # which file
                        'line': line_number,           # which line number
                        'content': line.strip(),       # line text (strip removes whitespace)
                        'match': match.group(0)[:50]   # what was matched (first 50 chars)
                    })

    except PermissionError:
        # No access to this file — just skip it
        pass
    except Exception as e:
        # Any other error — print a message and move on
        print(f"  ⚠️  Could not read file {filepath}: {e}")

    return findings


def scan_directory(directory_path):
    """
    Scans an entire directory recursively (including all subdirectories).

    directory_path — path to the project folder
    Returns: list of all found secrets
    """
    all_findings = []  # all found secrets
    files_scanned = 0  # counter of scanned files

    print(f"\n🔍 Starting scan: {directory_path}")
    print("=" * 60)

    # os.walk — walks through all folders and subfolders
    # root — current folder
    # dirs — list of subfolders inside it
    # files — list of files inside it
    for root, dirs, files in os.walk(directory_path):

        # Remove folders we want to skip from dirs
        # dirs[:] = ... — modifies the list in-place (important for os.walk!)
        dirs[:] = [d for d in dirs if d not in SKIP_FOLDERS]

        # Check each file
        for filename in files:
            # Get the file extension (e.g. .py from config.py)
            _, extension = os.path.splitext(filename)

            # Only scan files with relevant extensions
            if extension.lower() in SCAN_EXTENSIONS:
                # os.path.join combines folder path and filename
                filepath = os.path.join(root, filename)

                # Scan the file
                file_findings = scan_file(filepath)
                files_scanned += 1

                if file_findings:
                    # Found something suspicious!
                    print(f"  🚨 {filepath} — found {len(file_findings)} secret(s)!")
                    all_findings.extend(file_findings)  # add to the main list

    print("=" * 60)
    print(f"✅ Files scanned: {files_scanned}")

    return all_findings


def print_report(findings):
    """
    Prints a formatted report to the terminal.

    findings — list of all found secrets
    """
    if not findings:
        # Nothing found — great!
        print("\n✅ No secrets found! Repository is clean 🎉")
        return

    print(f"\n🚨 SECRETS FOUND: {len(findings)}")
    print("=" * 60)

    # Group findings by secret type
    by_type = {}
    for finding in findings:
        secret_type = finding['type']
        if secret_type not in by_type:
            by_type[secret_type] = []
        by_type[secret_type].append(finding)

    # Print each type
    for secret_type, items in by_type.items():
        print(f"\n🔑 {secret_type} ({len(items)} found):")

        for item in items:
            print(f"   📁 File: {item['file']}")
            print(f"   📍 Line {item['line']}: {item['content'][:80]}...")
            print()


def save_report(findings, output_file="secrets_report.json"):
    """
    Saves the report to a JSON file.
    Useful for storing results or sharing with your team.

    findings — list of secrets
    output_file — filename to save to
    """
    report = {
        'total_findings': len(findings),
        'findings': findings
    }

    # Write to file
    with open(output_file, 'w', encoding='utf-8') as f:
        # indent=2 — makes JSON pretty and readable
        # ensure_ascii=False — keeps non-ASCII characters as-is
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n💾 Report saved to: {output_file}")


# ============================================================
# ENTRY POINT — this runs when you type: python scanner.py
# ============================================================

if __name__ == "__main__":
    import sys  # sys.argv — command line arguments

    print("🔑 Secrets Scanner v1.0")
    print("Scanning for leaked API keys, passwords and tokens...\n")

    # If the user provided a folder path — use it
    # Example: python scanner.py /home/user/my-project
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        # Otherwise scan the current folder
        target = "."
        print("💡 Tip: you can specify a folder: python scanner.py /path/to/project")

    # Check that the folder exists
    if not os.path.exists(target):
        print(f"❌ Error: folder '{target}' not found!")
        sys.exit(1)  # exit with an error code

    # Run the scan!
    findings = scan_directory(target)

    # Print the report to the terminal
    print_report(findings)

    # If something was found — save to file
    if findings:
        save_report(findings)
        print("\n⚠️  IMPORTANT: Replace all found secrets immediately!")
        print("   Never commit secrets to a git repository!")
