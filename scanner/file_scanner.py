"""
file_scanner.py — Recursively discovers text/configuration files in a project.

Walks the directory tree, skips irrelevant folders (e.g. .git, node_modules),
and yields paths of files that should be scanned for cryptographic artefacts.
"""

import os

# File extensions we know how to scan (all text-based)
SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".java", ".cpp", ".c", ".h", ".go", ".rs", ".rb",
    ".yaml", ".yml", ".json", ".xml", ".toml",
    ".conf", ".cfg", ".ini", ".properties",
    ".txt", ".md", ".env", ".env.example",
    ".sh", ".bat", ".ps1",
}

# Filenames to scan regardless of extension
SUPPORTED_FILENAMES = {
    "Dockerfile", "Makefile", "requirements.txt", "package.json",
    "Gemfile", "Cargo.toml", "go.mod", "pom.xml", "build.gradle",
}

# Directories to always skip
SKIP_DIRS = {
    ".git", ".svn", ".hg",
    "node_modules", "vendor", "third_party",
    "__pycache__", ".pytest_cache", ".mypy_cache",
    ".venv", "venv", "env", ".env",
    "dist", "build", "out", "target",
    ".idea", ".vscode", ".vs",
    "site-packages", ".tox", ".eggs",
    "reports_output",
}

# Max file size to read (1 MB) — skip huge generated files
MAX_FILE_SIZE = 1_048_576


def scan_directory(project_path):
    """
    Walk a project directory and yield (absolute_path, relative_path)
    for every file that should be scanned.

    Args:
        project_path: Root directory to scan.

    Yields:
        Tuples of (absolute_path, relative_path).
    """
    project_path = os.path.abspath(project_path)

    for dirpath, dirnames, filenames in os.walk(project_path):
        # Remove skip directories IN-PLACE so os.walk won't descend into them
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            abs_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(abs_path, project_path)

            # Check if this file should be scanned
            if not _should_scan(filename, abs_path):
                continue

            yield abs_path, rel_path


def read_file_safe(file_path):
    """
    Read a file's contents safely.  Returns the text content,
    or None if the file cannot be read (binary, encoding error, etc.).
    """
    try:
        # Skip files that are too large
        if os.path.getsize(file_path) > MAX_FILE_SIZE:
            return None

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except (OSError, PermissionError):
        return None


def _should_scan(filename, abs_path):
    """Decide whether a file is worth scanning."""
    # Always scan known filenames
    if filename in SUPPORTED_FILENAMES:
        return True

    # Check extension
    _, ext = os.path.splitext(filename)
    if ext.lower() in SUPPORTED_EXTENSIONS:
        return True

    return False
