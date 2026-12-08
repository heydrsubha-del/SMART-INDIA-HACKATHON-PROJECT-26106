#!/usr/bin/env python3
"""Generate MANIFEST.sha256 deterministically (standard library only).

Usage (from the repository root):  python tools/generate_manifest.py [--check]

Policy (documented in README.md, "Integrity manifest"):
  * Files are the Git-tracked files (``git ls-files``) except MANIFEST.sha256 itself.
    Untracked local data, credentials, temporary files and private exports are never listed.
  * Text files are hashed after CRLF and lone CR are normalised to LF, so the manifest is
    identical on Windows and Linux checkouts.
  * Binary files are hashed as raw bytes and are never normalised. A file is binary if its
    extension is in BINARY_SUFFIXES (.eml evidence files must round-trip byte-for-byte, see
    .gitattributes), or it contains a NUL byte, or it is not valid UTF-8.
  * Output: header line, then ``<sha256>  <bytes>  <posix path>`` sorted by path (byte order),
    LF line endings. <bytes> is the length of the hashed (post-normalisation) content.
  * A tracked file missing from the working tree is an error: the missing paths are printed to stderr,
    nothing is written and the exit status is 2 (also under --check).
  * --check only reports whether the file on disk would change; it never writes.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

MANIFEST = "MANIFEST.sha256"
HEADER = "sha256  bytes  path"
BINARY_SUFFIXES = {".eml", ".mmdb", ".joblib", ".metrics", ".png", ".jpg", ".jpeg", ".gif",
                   ".ico", ".pdf", ".zip", ".gz", ".tar", ".bin", ".sqlite", ".sqlite3", ".db"}


class MissingTrackedFiles(Exception):
    """Raised when a Git-tracked file is absent from the working tree."""

    def __init__(self, paths):
        super().__init__("%d tracked file(s) missing" % len(paths))
        self.paths = list(paths)


def tracked_files(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True,
                         stdout=subprocess.PIPE).stdout
    return sorted({p for p in out.decode("utf-8").split("\0") if p and p != MANIFEST},
                  key=lambda p: p.encode("utf-8"))


def hashed_content(path, data):
    if Path(path).suffix.lower() in BINARY_SUFFIXES or b"\0" in data:
        return data
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def build(root):
    files = tracked_files(root)
    missing = [rel for rel in files if not (Path(root) / rel).is_file()]
    if missing:
        raise MissingTrackedFiles(missing)      # fail closed: never drop an entry silently
    lines = [HEADER]
    for rel in files:
        fp = Path(root) / rel
        content = hashed_content(rel, fp.read_bytes())
        lines.append("%s  %d  %s" % (hashlib.sha256(content).hexdigest(), len(content), rel))
    return "\n".join(lines) + "\n"


def main(argv):
    root = Path(__file__).resolve().parent.parent
    try:
        text = build(root)
    except MissingTrackedFiles as exc:
        sys.stderr.write("ERROR: %d tracked file(s) are missing from the working tree; the manifest was NOT written:\n"
                         % len(exc.paths))
        for rel in exc.paths:
            sys.stderr.write("  %s\n" % rel)
        sys.stderr.write("Restore them (git checkout -- <path>) or remove them from Git (git rm) and rerun.\n")
        return 2
    target = root / MANIFEST
    if "--check" in argv:
        current = target.read_bytes().replace(b"\r\n", b"\n").decode("utf-8") if target.exists() else None
        print("up to date" if current == text else "MANIFEST.sha256 is out of date")
        return 0 if current == text else 1
    target.write_bytes(text.encode("utf-8"))
    print("wrote %s (%d files)" % (MANIFEST, text.count("\n") - 1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
