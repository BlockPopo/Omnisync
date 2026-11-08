"""SOAR block registry persisted to backend/soar_blocks.json.

Blocked IPs and the response audit trail survive server restarts and browser refreshes.
Each IP can be blocked only once; a repeated request raises AlreadyBlockedError.
Unblock removes the IP and marks the matching history row as unblocked.
"""

import ipaddress
import logging
import threading
import uuid
from collections import OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from json_store import read_versioned_document, write_document_atomic

logger = logging.getLogger("omnisync.soar")

SOAR_STORE_PATH = Path(__file__).resolve().parent / "soar_blocks.json"
STORE_FORMAT_VERSION = 1
MAX_BLOCKED_IPS = 10_000
MAX_RESPONSE_HISTORY = 500
BLOCK_PLAYBOOK = "FortiGate Block IP"
BLOCK_POLICY = "FortiGate"
STORE_LABEL = "SOAR block store"


def canonical_ip(raw_ip: str) -> str:
    return str(ipaddress.ip_address(raw_ip))


def ensure_blockable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        raise ValueError("loopback, unspecified, multicast, reserved and link-local addresses cannot be blocked")


class ResponseRecord(BaseModel):
    response_id: str = Field(pattern=r"^SOAR-[0-9A-F]{10}$")
    ip: str
    playbook: str = Field(max_length=64)
    policy: str = Field(max_length=64)
    status: Literal["resolved", "unblocked"]
    resolved_at: str = Field(max_length=40)
    unblocked_at: str | None = Field(default=None, max_length=40)
    peak_count: int | None = Field(default=None, ge=0, le=1_000_000)
    vendors: list[str] = Field(default_factory=list, max_length=8)

    @field_validator("ip")
    @classmethod
    def normalize_ip(cls, ip: str) -> str:
        return canonical_ip(ip)


class AlreadyBlockedError(Exception):
    def __init__(self, ip: str, response_id: str):
        super().__init__(f"{ip} is already blocked by {response_id}")
        self.ip = ip
        self.response_id = response_id


class NotBlockedError(Exception):
    def __init__(self, ip: str):
        super().__init__(f"{ip} is not blocked")
        self.ip = ip


class SoarBlockRegistry:
    """`_write_lock` serializes mutations including their file write; `_lock` only guards the in-memory state,
    so readers (`snapshot` runs on every /api/logs poll) never wait for the disk."""

    def __init__(self, path: Path, capacity: int = MAX_BLOCKED_IPS, history_limit: int = MAX_RESPONSE_HISTORY):
        self._path = path
        self._capacity = capacity
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._blocked: OrderedDict[str, str] = OrderedDict()
        self._history: deque[ResponseRecord] = deque(maxlen=history_limit)
        self._load()

    def block(self, ip: str, peak_count: int | None = None, vendors: list[str] | None = None) -> dict:
        ip = canonical_ip(ip)
        with self._write_lock:
            with self._lock:
                if existing_response_id := self._blocked.get(ip):
                    raise AlreadyBlockedError(ip, existing_response_id)

                record = ResponseRecord(
                    response_id=f"SOAR-{uuid.uuid4().hex[:10].upper()}",
                    ip=ip,
                    playbook=BLOCK_PLAYBOOK,
                    policy=BLOCK_POLICY,
                    status="resolved",
                    resolved_at=datetime.now().astimezone().isoformat(timespec="seconds"),
                    peak_count=peak_count,
                    vendors=vendors or [],
                )
                self._remember_block(ip, record.response_id)
                self._history.appendleft(record)
                document = self._document()
            self._persist(document)
        return record.model_dump()

    def unblock(self, ip: str) -> dict:
        """Raises OSError (state rolled back) when the change cannot be saved."""
        ip = canonical_ip(ip)
        with self._write_lock:
            with self._lock:
                response_id = self._blocked.pop(ip, None)
                if response_id is None:
                    raise NotBlockedError(ip)
                updated = self._mark_unblocked(response_id, ip)
                document = self._document()
            try:
                write_document_atomic(self._path, document)
            except OSError:
                with self._lock:
                    self._remember_block(ip, response_id)
                    self._restore_resolved(response_id)
                raise
        return updated

    def snapshot(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._blocked)

    def history(self) -> list[dict]:
        with self._lock:
            return [record.model_dump() for record in self._history]

    def _remember_block(self, ip: str, response_id: str) -> None:
        self._blocked[ip] = response_id
        self._blocked.move_to_end(ip)
        while len(self._blocked) > self._capacity:
            self._blocked.popitem(last=False)

    def _load(self) -> None:
        document = read_versioned_document(self._path, STORE_FORMAT_VERSION, STORE_LABEL)
        if document is None:
            return

        raw_blocked = document.get("blocked_ips")
        for raw_ip, response_id in (raw_blocked.items() if isinstance(raw_blocked, dict) else []):
            try:
                self._remember_block(canonical_ip(raw_ip), str(response_id))
            except ValueError:
                logger.warning("Skipping invalid blocked IP in %s: %r", self._path.name, raw_ip)

        raw_history = document.get("history")
        for raw_record in reversed(raw_history if isinstance(raw_history, list) else []):
            try:
                record = ResponseRecord.model_validate(raw_record)
            except ValidationError:
                logger.warning("Skipping invalid SOAR history record in %s", self._path.name)
                continue
            self._history.appendleft(record)
            if record.status == "resolved" and record.ip not in self._blocked:
                self._remember_block(record.ip, record.response_id)

        logger.info("Restored %d blocked IP(s) and %d response record(s)", len(self._blocked), len(self._history))

    def _mark_unblocked(self, response_id: str, ip: str) -> dict:
        unblocked_at = datetime.now().astimezone().isoformat(timespec="seconds")
        for index, record in enumerate(self._history):
            if record.response_id != response_id:
                continue
            updated = record.model_copy(update={"status": "unblocked", "unblocked_at": unblocked_at})
            self._history[index] = updated
            return updated.model_dump()
        return {
            "response_id": response_id,
            "ip": ip,
            "playbook": BLOCK_PLAYBOOK,
            "policy": BLOCK_POLICY,
            "status": "unblocked",
            "unblocked_at": unblocked_at,
        }

    def _restore_resolved(self, response_id: str) -> None:
        for index, record in enumerate(self._history):
            if record.response_id == response_id and record.status == "unblocked":
                self._history[index] = record.model_copy(update={"status": "resolved", "unblocked_at": None})
                return

    def _document(self) -> dict:
        return {
            "version": STORE_FORMAT_VERSION,
            "blocked_ips": dict(self._blocked),
            "history": [record.model_dump() for record in self._history],
        }

    def _persist(self, document: dict) -> None:
        try:
            write_document_atomic(self._path, document)
        except OSError as error:
            logger.error("Could not persist SOAR blocks (kept in memory until restart): %s", error)
