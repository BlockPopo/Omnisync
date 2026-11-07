"""Crash-safe JSON persistence shared by the AI briefing cache and the SOAR block registry."""

import json
import logging
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("omnisync.store")

REPLACE_ATTEMPTS = 5
ICACLS_TIMEOUT_SECONDS = 10


def read_versioned_document(path: Path, version: int, label: str) -> dict | None:
    """Return the stored document, or None when missing; unreadable/foreign files are quarantined."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        quarantine(path, label, f"unreadable ({error})")
        return None

    if not isinstance(document, dict) or document.get("version") != version:
        quarantine(path, label, "unexpected format")
        return None
    return document


def quarantine(path: Path, label: str, reason: str) -> None:
    quarantine_path = path.with_name(f"{path.stem}.corrupt-{datetime.now():%Y%m%d%H%M%S}.json")
    try:
        path.replace(quarantine_path)
        logger.warning("%s %s; moved to %s and starting empty", label, reason, quarantine_path.name)
    except OSError as error:
        logger.warning("%s %s and could not be moved aside: %s", label, reason, error)


def restrict_to_owner(path: Path) -> None:
    """Best effort: only the current user may access `path`. 0600 on POSIX, an owner-only ACL on Windows."""
    if os.name != "nt":
        os.chmod(path, 0o600)
        return
    user = os.environ.get("USERNAME")
    if not user:
        logger.warning("Could not restrict %s to its owner: USERNAME is not set", path.name)
        return
    try:
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(F)"],
            capture_output=True,
            timeout=ICACLS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        logger.warning("Could not restrict %s to its owner: %s", path.name, error)
        return
    if result.returncode != 0:
        logger.warning("Could not restrict %s to its owner (icacls exit code %d)", path.name, result.returncode)


def write_document_atomic(path: Path, document: dict, private: bool = False) -> None:
    """Write via a temp file + os.replace so a crash never leaves a half-written file. Raises OSError.

    `private` limits the file to its owner before the content is written, for files that hold secrets.
    """
    temp_path = path.with_name(f"{path.name}.tmp")
    try:
        if private:
            temp_path.touch()
            restrict_to_owner(temp_path)
        temp_path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
        for attempt in range(1, REPLACE_ATTEMPTS + 1):
            try:
                os.replace(temp_path, path)
                return
            except PermissionError:
                if attempt == REPLACE_ATTEMPTS:
                    raise
                time.sleep(0.1 * attempt)
    except OSError:
        temp_path.unlink(missing_ok=True)
        raise
