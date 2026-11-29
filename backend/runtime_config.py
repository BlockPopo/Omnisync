"""Operator-tunable runtime settings persisted to backend/runtime_config.json.

Values are validated against allow-lists, written atomically, and only then applied in memory,
so the running server and the file on disk never disagree.

The Gemini API key is the one secret in here. It is write-only for clients: it is excluded from every
serialization (API responses, logs) and is only ever written to the owner-only config file. Clients learn
only *which* key is in use (`describe()["gemini_api_key"]`), never its value.
"""

import logging
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from json_store import quarantine, read_versioned_document, write_document_atomic
from ollama_models import env_default_ollama_model, is_valid_model_name, warn_invalid_env_once

logger = logging.getLogger("omnisync.config")

RUNTIME_CONFIG_PATH = Path(__file__).resolve().parent / "runtime_config.json"
CONFIG_FORMAT_VERSION = 1
CONFIG_LABEL = "Runtime config"

ALERT_THRESHOLD_OPTIONS = (3, 5, 10)
DEFAULT_ALERT_THRESHOLD = 5

AI_MODEL_OPTIONS = {
    "gemini-3.5-flash-lite": "경량 · 2~8초 응답 (권장)",
    "gemini-3.5-flash": "표준 · 정확도와 속도의 균형",
    "gemini-3.8-flash": "최신 · 응답이 30초를 넘으면 시간 초과될 수 있음",
    "gemini-2.5-flash": "구형 · 신규 API 키에서는 404가 날 수 있음",
}
DEFAULT_AI_MODEL = "gemini-3.5-flash-lite"

AI_PROVIDER_OPTIONS = {
    "gemini": {
        "label": "Cloud: Gemini (Masked)",
        "description": "Google Gemini 클라우드 API. 사설 IP·이메일·사내 도메인을 가명 토큰으로 치환한 데이터만 전송하고, 결과는 서버에서 원본으로 복원합니다.",
    },
    "ollama": {
        "label": "Local: Ollama (Closed Network)",
        "description": "사내에 구축한 Ollama 로컬 LLM. 로그가 외부로 나가지 않으므로 마스킹 없이 원본을 분석합니다. Ollama가 실행 중이어야 합니다.",
    },
    "hybrid": {
        "label": "Hybrid: Gemini (Masked) + Ollama (Local Synthesis)",
        "description": "1차로 마스킹한 데이터를 Gemini가 분석해 초안을 만들고, 2차로 원본 로그와 초안을 사내 Ollama가 융합해 최종 결과를 완성합니다. 원본은 외부로 나가지 않으며, Gemini를 쓸 수 없으면 Ollama 단독 분석으로 자동 전환합니다. 두 엔진을 차례로 호출하므로 시간이 더 걸립니다.",
    },
}
DEFAULT_AI_PROVIDER = "gemini"


GEMINI_API_KEY_PATTERN = re.compile(r"[\x21-\x7E]{16,512}")
GEMINI_API_KEY_ENV = "GEMINI_API_KEY"
KEY_HINT_VISIBLE_CHARACTERS = 4


def env_default_ai_model() -> str:
    env_model = os.getenv("GEMINI_MODEL", "").strip()
    if not env_model:
        return DEFAULT_AI_MODEL
    if env_model in AI_MODEL_OPTIONS:
        return env_model
    warn_invalid_env_once("GEMINI_MODEL", DEFAULT_AI_MODEL)
    return DEFAULT_AI_MODEL


@dataclass(frozen=True)
class ResolvedGeminiKey:
    value: str = field(default="", repr=False)
    source: str = "none"


def resolve_gemini_api_key(runtime_key: str) -> ResolvedGeminiKey:
    """The key saved in Settings always wins; the GEMINI_API_KEY environment variable is the fallback."""
    if runtime_key.strip():
        return ResolvedGeminiKey(runtime_key.strip(), "runtime")
    env_key = os.getenv(GEMINI_API_KEY_ENV, "").strip()
    return ResolvedGeminiKey(env_key, "env") if env_key else ResolvedGeminiKey()


class RuntimeSettings(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    alert_threshold: int = Field(default=DEFAULT_ALERT_THRESHOLD)
    ai_model: str = Field(default_factory=env_default_ai_model)
    ai_provider: str = Field(default=DEFAULT_AI_PROVIDER)
    ollama_model: str = Field(default_factory=env_default_ollama_model)
    # Secret: never serialized by model_dump()/JSON, so it cannot leak into responses or logs by accident.
    gemini_api_key: str = Field(default="", exclude=True, repr=False)

    @field_validator("gemini_api_key")
    @classmethod
    def gemini_key_looks_valid(cls, api_key: str | None) -> str | None:
        if api_key is None:
            return None
        cleaned = api_key.strip()
        if cleaned and not GEMINI_API_KEY_PATTERN.fullmatch(cleaned):
            raise ValueError("Gemini API 키 형식이 올바르지 않습니다 (공백 없는 영문·숫자·기호 16자 이상).")
        return cleaned

    @field_validator("alert_threshold")
    @classmethod
    def threshold_in_options(cls, threshold: int) -> int:
        if threshold not in ALERT_THRESHOLD_OPTIONS:
            raise ValueError(f"alert_threshold must be one of {list(ALERT_THRESHOLD_OPTIONS)}")
        return threshold

    @field_validator("ai_model")
    @classmethod
    def model_in_options(cls, model: str) -> str:
        if model not in AI_MODEL_OPTIONS:
            raise ValueError(f"ai_model must be one of {list(AI_MODEL_OPTIONS)}")
        return model

    @field_validator("ai_provider")
    @classmethod
    def provider_in_options(cls, provider: str) -> str:
        if provider not in AI_PROVIDER_OPTIONS:
            raise ValueError(f"ai_provider must be one of {list(AI_PROVIDER_OPTIONS)}")
        return provider

    @field_validator("ollama_model")
    @classmethod
    def ollama_model_is_valid_name(cls, model: str) -> str:
        cleaned = model.strip()
        if not is_valid_model_name(cleaned):
            raise ValueError("ollama_model must look like 'llama3.1' or 'qwen2.5:7b'")
        return cleaned


class RuntimeSettingsUpdate(RuntimeSettings):
    """PUT body. The key is optional so saving other settings never wipes or re-sends it:
    omitted/blank keeps the stored key, a value replaces it, `clear_gemini_api_key` removes it (back to .env)."""

    gemini_api_key: str | None = Field(default=None, exclude=True, repr=False)
    clear_gemini_api_key: bool = False


def stored_settings(settings: RuntimeSettings) -> dict:
    """The on-disk form: the normal fields plus the secret (only when one is set)."""
    document = settings.model_dump()
    if settings.gemini_api_key:
        document["gemini_api_key"] = settings.gemini_api_key
    return document


def describe_gemini_key(runtime_key: str) -> dict:
    """What clients may know about the key in use: where it comes from, the last characters of a saved key,
    and whether the .env key would take over if the saved one were removed."""
    resolved = resolve_gemini_api_key(runtime_key)
    hint = f"••••{resolved.value[-KEY_HINT_VISIBLE_CHARACTERS:]}" if resolved.source == "runtime" else None
    return {
        "source": resolved.source,
        "hint": hint,
        "env_fallback": bool(os.getenv(GEMINI_API_KEY_ENV, "").strip()),
    }


def describe_key_change(previous_key: str, new_key: str) -> str:
    if previous_key == new_key:
        return "unchanged"
    return "cleared" if not new_key else "updated"


def settings_options() -> dict:
    return {
        "alert_thresholds": list(ALERT_THRESHOLD_OPTIONS),
        "ai_models": [{"id": model, "description": description} for model, description in AI_MODEL_OPTIONS.items()],
        "ai_providers": [{"id": provider, **details} for provider, details in AI_PROVIDER_OPTIONS.items()],
    }


class RuntimeConfigStore:
    def __init__(self, path: Path):
        self._path = path
        self._lock = threading.Lock()
        self._settings, self._updated_at = self._load()

    @property
    def settings(self) -> RuntimeSettings:
        return self._settings

    def describe(self) -> dict:
        with self._lock:
            return {
                "settings": self._settings.model_dump(),
                "updated_at": self._updated_at,
                "options": settings_options(),
                "gemini_api_key": describe_gemini_key(self._settings.gemini_api_key),
            }

    def update(self, change: RuntimeSettingsUpdate) -> dict:
        """Persist first, then apply; raises OSError if the file cannot be written."""
        with self._lock:
            previous = self._settings
            api_key = self._next_api_key(change, previous.gemini_api_key)
            new_settings = RuntimeSettings.model_validate({**change.model_dump(), "gemini_api_key": api_key})
            updated_at = datetime.now().astimezone().isoformat(timespec="seconds")
            write_document_atomic(
                self._path,
                {"version": CONFIG_FORMAT_VERSION, "updated_at": updated_at, "settings": stored_settings(new_settings)},
                private=True,
            )
            self._settings, self._updated_at = new_settings, updated_at
        logger.info(
            "Runtime config updated: %s -> %s (Gemini API key: %s)",
            previous.model_dump(),
            new_settings.model_dump(),
            describe_key_change(previous.gemini_api_key, api_key),
        )
        return self.describe()

    @staticmethod
    def _next_api_key(change: RuntimeSettingsUpdate, current_key: str) -> str:
        if change.gemini_api_key:
            return change.gemini_api_key
        return "" if change.clear_gemini_api_key else current_key

    def _load(self) -> tuple[RuntimeSettings, str | None]:
        document = read_versioned_document(self._path, CONFIG_FORMAT_VERSION, CONFIG_LABEL)
        if document is None:
            return RuntimeSettings(), None
        try:
            settings = RuntimeSettings.model_validate(document.get("settings"))
        except ValidationError as error:
            quarantine(self._path, CONFIG_LABEL, f"has invalid settings ({error.error_count()} error(s))")
            return RuntimeSettings(), None
        logger.info("Loaded runtime config: %s", settings.model_dump())
        updated_at = document.get("updated_at")
        return settings, updated_at if isinstance(updated_at, str) else None
