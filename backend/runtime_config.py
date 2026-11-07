"""Operator-tunable runtime settings persisted to backend/runtime_config.json.

Values are validated against allow-lists, written atomically, and only then applied in memory,
so the running server and the file on disk never disagree.
"""

import logging
import os
import threading
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError, field_validator

from json_store import quarantine, read_versioned_document, write_document_atomic
from ollama_models import env_default_ollama_model, is_valid_model_name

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
}
DEFAULT_AI_PROVIDER = "gemini"


def env_default_ai_model() -> str:
    env_model = os.getenv("GEMINI_MODEL", "").strip()
    return env_model if env_model in AI_MODEL_OPTIONS else DEFAULT_AI_MODEL


class RuntimeSettings(BaseModel):
    alert_threshold: int = Field(default=DEFAULT_ALERT_THRESHOLD)
    ai_model: str = Field(default_factory=env_default_ai_model)
    ai_provider: str = Field(default=DEFAULT_AI_PROVIDER)
    ollama_model: str = Field(default_factory=env_default_ollama_model)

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
            return {"settings": self._settings.model_dump(), "updated_at": self._updated_at, "options": settings_options()}

    def update(self, new_settings: RuntimeSettings) -> dict:
        """Persist first, then apply; raises OSError if the file cannot be written."""
        with self._lock:
            updated_at = datetime.now().astimezone().isoformat(timespec="seconds")
            write_document_atomic(
                self._path,
                {"version": CONFIG_FORMAT_VERSION, "updated_at": updated_at, "settings": new_settings.model_dump()},
            )
            previous = self._settings
            self._settings, self._updated_at = new_settings, updated_at
        logger.info("Runtime config updated: %s -> %s", previous.model_dump(), new_settings.model_dump())
        return self.describe()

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
