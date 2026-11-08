"""Crash-safe JSON persistence shared by the AI briefing cache, the SOAR block registry and the runtime config."""

import json
import logging
import os
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("omnisync.store")

REPLACE_ATTEMPTS = 5
READ_ATTEMPTS = 5
RETRY_BASE_DELAY_SECONDS = 0.1
ICACLS_TIMEOUT_SECONDS = 10
MAX_QUARANTINED_FILES = 5


def read_text_with_retry(path: Path) -> str:
    """Reads `path`, retrying when another process (antivirus, indexer) briefly holds it. Raises OSError."""
    for attempt in range(1, READ_ATTEMPTS + 1):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if attempt == READ_ATTEMPTS:
                raise
            time.sleep(RETRY_BASE_DELAY_SECONDS * attempt)
    raise AssertionError("unreachable")


def read_versioned_document(path: Path, version: int, label: str) -> dict | None:
    """Return the stored document, or None when it is missing or cannot be used.

    A file whose *content* is broken (invalid JSON, wrong shape or version) is quarantined. A file that merely
    cannot be *read* right now is left untouched: moving a healthy file aside would silently lose its data.
    """
    try:
        text = read_text_with_retry(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        logger.error("%s could not be read (%s); starting empty and leaving the file untouched", label, error)
        return None

    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as error:
        quarantine(path, label, f"is not valid JSON ({type(error).__name__})")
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
        return
    prune_quarantine(path)


def prune_quarantine(path: Path) -> None:
    try:
        quarantined = sorted(path.parent.glob(f"{path.stem}.corrupt-*.json"))
        for stale in quarantined[:-MAX_QUARANTINED_FILES]:
            stale.unlink(missing_ok=True)
    except OSError as error:
        logger.warning("Could not prune quarantined copies of %s: %s", path.name, error)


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


def unique_temp_path(path: Path) -> Path:
    return path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")


def write_durably(temp_path: Path, content: str, private: bool) -> None:
    if private:
        temp_path.touch()
        restrict_to_owner(temp_path)
    with temp_path.open("w", encoding="utf-8") as temp_file:
        temp_file.write(content)
        temp_file.flush()
        os.fsync(temp_file.fileno())


def replace_with_retry(temp_path: Path, path: Path) -> None:
    for attempt in range(1, REPLACE_ATTEMPTS + 1):
        try:
            os.replace(temp_path, path)
            return
        except PermissionError:
            if attempt == REPLACE_ATTEMPTS:
                raise
            time.sleep(RETRY_BASE_DELAY_SECONDS * attempt)


def write_document_atomic(path: Path, document: dict, private: bool = False) -> None:
    """Write via a unique temp file + fsync + os.replace so a crash never leaves a half-written file.

    Raises OSError (disk full, permissions, ...); the temp file is removed on any failure.
    `private` limits the file to its owner before the content is written, for files that hold secrets.
    """
    temp_path = unique_temp_path(path)
    try:
        content = json.dumps(document, ensure_ascii=False, indent=2)
        write_durably(temp_path, content, private)
        replace_with_retry(temp_path, path)
    except BaseException as error:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            logger.warning("Could not remove temp file %s", temp_path.name)
        if isinstance(error, (TypeError, ValueError)):
            raise OSError(f"document of {path.name} is not serializable: {error}") from error
        raise
