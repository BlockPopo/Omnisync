"""Ollama model management behind the Settings page: which models are installed and downloading a missing one.

`list_installed_models` wraps Ollama's `GET /api/tags`. `run_pull` streams `POST /api/pull` in a background task and
reports progress to an in-memory `OllamaPullTracker`, which the API exposes so the UI can poll a progress bar.
Nothing here raises into the server: every failure becomes an `OllamaAdminError` or a failed pull state.
"""

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger("omnisync.ollama")

OLLAMA_BASE_URL_ENV = "OLLAMA_BASE_URL"
OLLAMA_MODEL_ENV = "OLLAMA_MODEL"
OLLAMA_DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "llama3.1"
ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

TAGS_PATH = "/api/tags"
PULL_PATH = "/api/pull"
CONNECT_TIMEOUT_SECONDS = 5.0
TAGS_READ_TIMEOUT_SECONDS = 10.0
PULL_IDLE_TIMEOUT_SECONDS = 120.0

MODEL_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")
DEFAULT_TAG = "latest"
MAX_ERROR_LENGTH = 200

MAX_CONCURRENT_PULLS = 2
PULL_STALL_SECONDS = 300.0
RETENTION_SECONDS = 600.0
MAX_TRACKED_PULLS = 32

OLLAMA_NOT_RUNNING_MESSAGE = "Ollama가 실행 중이 아닙니다. 공식 홈페이지(https://ollama.com)에서 설치 후 실행해 주세요."
PULL_INTERRUPTED_MESSAGE = "모델 다운로드가 중간에 끊겼습니다. 다시 시도하세요."
PULL_STALLED_MESSAGE = "모델 다운로드가 진행되지 않아 중단했습니다. 네트워크를 확인한 뒤 다시 시도하세요."
PULL_UNEXPECTED_MESSAGE = "모델 다운로드 중 예기치 못한 오류가 발생했습니다."

PullStatus = Literal["pulling", "success", "error"]
StartResult = Literal["started", "already_pulling", "full"]


class OllamaAdminError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class OllamaNotRunningError(OllamaAdminError):
    """Ollama is not installed, not running, or the configured URL is wrong."""

    def __init__(self) -> None:
        super().__init__(503, OLLAMA_NOT_RUNNING_MESSAGE)


@lru_cache(maxsize=None)
def warn_invalid_env_once(variable: str, fallback: str) -> None:
    """The value itself is never logged: an endpoint may embed credentials."""
    logger.warning("Ignoring invalid %s; falling back to %s", variable, fallback)


@lru_cache(maxsize=16)
def resolve_base_url(raw_url: str) -> str:
    """A bare `host:port` gets `http://`; anything that is not an http(s) URL with a host falls back to the default."""
    candidate = raw_url.strip()
    if not candidate:
        return OLLAMA_DEFAULT_BASE_URL
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = urlsplit(candidate)
        is_usable = parsed.scheme in ALLOWED_URL_SCHEMES and bool(parsed.hostname)
    except ValueError:
        is_usable = False
    if not is_usable:
        warn_invalid_env_once(OLLAMA_BASE_URL_ENV, OLLAMA_DEFAULT_BASE_URL)
        return OLLAMA_DEFAULT_BASE_URL
    return candidate.rstrip("/")


def ollama_base_url() -> str:
    return resolve_base_url(os.getenv(OLLAMA_BASE_URL_ENV, ""))


def is_valid_model_name(name: str) -> bool:
    return bool(MODEL_NAME_PATTERN.fullmatch(name))


def env_default_ollama_model() -> str:
    env_model = os.getenv(OLLAMA_MODEL_ENV, "").strip()
    if not env_model:
        return DEFAULT_OLLAMA_MODEL
    if is_valid_model_name(env_model):
        return env_model
    warn_invalid_env_once(OLLAMA_MODEL_ENV, DEFAULT_OLLAMA_MODEL)
    return DEFAULT_OLLAMA_MODEL


def normalize_model_name(name: str) -> str:
    """`llama3.1` and `llama3.1:latest` are the same model to Ollama."""
    cleaned = name.strip().lower()
    last_segment = cleaned.rsplit("/", 1)[-1]
    return cleaned if ":" in last_segment else f"{cleaned}:{DEFAULT_TAG}"


def is_model_installed(installed_models: list[str], requested_model: str) -> bool:
    wanted = normalize_model_name(requested_model)
    return any(normalize_model_name(name) == wanted for name in installed_models)


def list_installed_models(base_url: str, transport: httpx.BaseTransport | None = None) -> list[str]:
    timeout = httpx.Timeout(TAGS_READ_TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS)
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            response = client.get(f"{base_url}{TAGS_PATH}")
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.InvalidURL, httpx.UnsupportedProtocol) as error:
        raise OllamaNotRunningError() from error
    except httpx.TimeoutException as error:
        raise OllamaAdminError(504, "Ollama가 응답하지 않습니다. 잠시 후 다시 확인하세요.") from error
    except httpx.HTTPError as error:
        raise OllamaNotRunningError() from error

    if response.status_code >= 400:
        raise OllamaAdminError(502, f"Ollama가 오류를 반환했습니다 (HTTP {response.status_code}).")
    try:
        entries = response.json().get("models") or []
    except (ValueError, AttributeError) as error:
        raise OllamaAdminError(502, "Ollama 응답을 해석할 수 없습니다.") from error
    names = (entry.get("name") or entry.get("model") for entry in entries if isinstance(entry, dict))
    return [name for name in names if isinstance(name, str) and name]


@dataclass(frozen=True)
class PullState:
    model: str
    status: PullStatus
    phase: str
    completed: int
    total: int
    started_at: float
    updated_at: float
    finished_at: float | None = None
    error_status: int | None = None
    error_message: str | None = None

    def to_body(self) -> dict:
        percent = round(self.completed * 100 / self.total) if self.total > 0 else None
        return {
            "model": self.model,
            "status": self.status,
            "phase": self.phase,
            "completed": self.completed,
            "total": self.total,
            "percent": min(percent, 100) if percent is not None else None,
            "error": self.error_message,
        }


class OllamaPullTracker:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._pulls: dict[str, PullState] = {}

    def try_start(self, model: str) -> tuple[StartResult, PullState | None]:
        key = normalize_model_name(model)
        with self._lock:
            self._expire_locked()
            existing = self._pulls.get(key)
            if existing and existing.status == "pulling":
                return "already_pulling", existing
            if sum(pull.status == "pulling" for pull in self._pulls.values()) >= MAX_CONCURRENT_PULLS:
                return "full", None
            now = self._clock()
            state = PullState(model, "pulling", "다운로드 준비 중", 0, 0, now, now)
            self._pulls[key] = state
            return "started", state

    def update(self, model: str, phase: str, completed: int, total: int) -> None:
        self._change(model, phase=phase, completed=completed, total=total, updated_at=self._clock())

    def mark_done(self, model: str) -> None:
        state = self.get(model)
        total = state.total if state else 0
        self._change(model, status="success", phase="다운로드 완료", completed=total, finished_at=self._clock())

    def mark_failed(self, model: str, error_status: int, error_message: str) -> None:
        self._change(
            model, status="error", error_status=error_status, error_message=error_message, finished_at=self._clock()
        )

    def get(self, model: str) -> PullState | None:
        with self._lock:
            self._expire_locked()
            return self._pulls.get(normalize_model_name(model))

    def _change(self, model: str, **changes) -> None:
        key = normalize_model_name(model)
        with self._lock:
            state = self._pulls.get(key)
            if state is not None and state.status == "pulling":
                self._pulls[key] = replace(state, **changes)

    def _expire_locked(self) -> None:
        now = self._clock()
        for key, state in list(self._pulls.items()):
            if state.status == "pulling" and now - state.updated_at > PULL_STALL_SECONDS:
                self._pulls[key] = replace(
                    state, status="error", finished_at=now, error_status=504, error_message=PULL_STALLED_MESSAGE
                )
            elif state.finished_at is not None and now - state.finished_at > RETENTION_SECONDS:
                del self._pulls[key]
        while len(self._pulls) > MAX_TRACKED_PULLS:
            oldest_finished = next((key for key, state in self._pulls.items() if state.status != "pulling"), None)
            if oldest_finished is None:
                break
            del self._pulls[oldest_finished]


def describe_pull_error(model: str, raw_error: str) -> str:
    lowered = raw_error.lower()
    if "file does not exist" in lowered or "not found" in lowered:
        return f"모델 '{model}'을(를) 찾을 수 없습니다. 모델 이름을 확인하세요."
    return f"모델 다운로드에 실패했습니다: {raw_error[:MAX_ERROR_LENGTH]}"


def parse_progress_line(line: str) -> dict | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def run_pull(
    base_url: str,
    model: str,
    tracker: OllamaPullTracker,
    transport: httpx.BaseTransport | None = None,
) -> None:
    """Background task: stream `/api/pull` and keep the tracker current. Always leaves a terminal state behind."""
    timeout = httpx.Timeout(PULL_IDLE_TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS)
    layers: dict[str, tuple[int, int]] = {}
    finished = False
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            with client.stream("POST", f"{base_url}{PULL_PATH}", json={"model": model, "stream": True}) as response:
                if response.status_code >= 400:
                    response.read()
                    tracker.mark_failed(model, 502, describe_pull_error(model, response.text.strip() or f"HTTP {response.status_code}"))
                    return
                for line in response.iter_lines():
                    data = parse_progress_line(line) if line.strip() else None
                    if data is None:
                        continue
                    if error := data.get("error"):
                        tracker.mark_failed(model, 502, describe_pull_error(model, str(error)))
                        return
                    status_text = str(data.get("status") or "")
                    if status_text == "success":
                        finished = True
                        break
                    digest, total, completed = data.get("digest"), data.get("total"), data.get("completed")
                    if isinstance(digest, str) and isinstance(total, int):
                        layers[digest] = (completed if isinstance(completed, int) else 0, total)
                    tracker.update(
                        model,
                        status_text or "다운로드 중",
                        sum(done for done, _ in layers.values()),
                        sum(size for _, size in layers.values()),
                    )
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.InvalidURL, httpx.UnsupportedProtocol):
        tracker.mark_failed(model, 503, OLLAMA_NOT_RUNNING_MESSAGE)
        return
    except httpx.TimeoutException:
        tracker.mark_failed(model, 504, PULL_STALLED_MESSAGE)
        return
    except httpx.HTTPError:
        tracker.mark_failed(model, 502, PULL_INTERRUPTED_MESSAGE)
        return
    except Exception:
        logger.exception("Unexpected failure while pulling Ollama model %s", model)
        tracker.mark_failed(model, 500, PULL_UNEXPECTED_MESSAGE)
        return

    if finished:
        tracker.mark_done(model)
    else:
        tracker.mark_failed(model, 502, PULL_INTERRUPTED_MESSAGE)
