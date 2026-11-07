"""LLM engines behind one interface (Strategy pattern): cloud Gemini or an on-premise Ollama.

`BaseLLMProvider.analyze` is a template method: optionally mask the prompt, ask the engine, unmask the answer,
validate it. A concrete engine only implements `_complete` (prompt text in, raw JSON answer out). The request
handler picks the engine from the runtime settings and injects it (`create_llm_provider` + FastAPI `Depends`),
so the briefing pipeline never knows which engine it is talking to.

- GeminiProvider sends data to a cloud service, so every outbound prompt is pseudonymized first (masking_utils).
- OllamaProvider runs inside the closed network; nothing leaves it, so no masking is needed.
"""

import logging
import os
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import ClassVar

import httpx

from masking_utils import mask_sensitive_data
from runtime_config import RuntimeSettings
from threat_briefing import RESPONSE_SCHEMA, SYSTEM_INSTRUCTION, BriefingError, ThreatBriefing, parse_briefing

logger = logging.getLogger("omnisync.llm")

GEMINI_TIMEOUT_SECONDS = 60
GENERATION_TEMPERATURE = 0.2

OLLAMA_BASE_URL_ENV = "OLLAMA_BASE_URL"
OLLAMA_MODEL_ENV = "OLLAMA_MODEL"
OLLAMA_DEFAULT_BASE_URL = "http://localhost:11434"
OLLAMA_DEFAULT_MODEL = "llama3.1"
OLLAMA_GENERATE_PATH = "/api/generate"
OLLAMA_CONNECT_TIMEOUT_SECONDS = 5.0
OLLAMA_READ_TIMEOUT_SECONDS = 100.0

LOCAL_LLM_CONNECTION_MESSAGE = "로컬 LLM 연결 실패"


@dataclass(frozen=True)
class ProviderResult:
    briefing: ThreatBriefing
    masked_item_count: int = 0


class LocalLLMConnectionError(BriefingError):
    """The on-premise LLM endpoint could not be reached (not installed, not running, wrong URL...)."""

    def __init__(self, base_url: str):
        super().__init__(
            503,
            f"{LOCAL_LLM_CONNECTION_MESSAGE}: {base_url} 에 연결할 수 없습니다. Ollama가 설치·실행 중인지 확인하세요.",
        )


class BaseLLMProvider(ABC):
    provider_id: ClassVar[str]
    masks_outbound_data: ClassVar[bool] = False

    @property
    @abstractmethod
    def model_label(self) -> str:
        """Recorded next to every cached briefing so analysts can see which engine produced it."""

    def ensure_ready(self) -> None:
        """Cheap pre-flight check run before any background work is scheduled; raise BriefingError when not usable."""

    @abstractmethod
    def _complete(self, prompt: str) -> str:
        """Send the (already masked, if required) prompt and return the engine's raw JSON answer."""

    def analyze(self, prompt: str) -> ProviderResult:
        masking = mask_sensitive_data(prompt) if self.masks_outbound_data else None
        raw_answer = self._complete(masking.masked_text if masking else prompt)
        if masking:
            raw_answer = masking.unmask(raw_answer)
        return ProviderResult(parse_briefing(raw_answer), masking.masked_item_count if masking else 0)


@lru_cache(maxsize=2)
def gemini_client(api_key: str):
    try:
        from google import genai
        from google.genai import types
    except ImportError as error:
        raise BriefingError(503, "google-genai 패키지가 설치되어 있지 않습니다.") from error
    return genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=GEMINI_TIMEOUT_SECONDS * 1000))


def api_error_to_briefing_error(error: Exception, model_name: str) -> BriefingError:
    code = getattr(error, "code", None)
    message = str(getattr(error, "message", "") or error)
    if code == 429:
        return BriefingError(429, "Gemini API 호출 한도를 초과했습니다. 잠시 후 다시 시도하세요.")
    if code in (401, 403) or (code == 400 and "api key" in message.lower()):
        return BriefingError(502, "Gemini API 키가 유효하지 않거나 권한이 없습니다.")
    if code == 404:
        return BriefingError(502, f"Gemini 모델 '{model_name}'을(를) 사용할 수 없습니다. Settings에서 다른 AI 모델을 선택하세요.")
    if isinstance(code, int) and code >= 500:
        return BriefingError(502, "Gemini 서버에 일시적인 오류가 발생했습니다. 다시 시도하세요.")
    logger.warning("Gemini API error (%s): %s", code, message)
    return BriefingError(502, "Gemini API 호출에 실패했습니다.")


class GeminiProvider(BaseLLMProvider):
    """Cloud engine. Only pseudonymized prompts are ever sent; answers are unmasked locally."""

    provider_id = "gemini"
    masks_outbound_data = True

    def __init__(self, model_name: str):
        self._model_name = model_name

    @property
    def model_label(self) -> str:
        return self._model_name

    def ensure_ready(self) -> None:
        self._api_key()

    @staticmethod
    def _api_key() -> str:
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not api_key:
            raise BriefingError(503, "GEMINI_API_KEY가 설정되지 않았습니다. backend/.env를 확인하세요.")
        return api_key

    def _complete(self, prompt: str) -> str:
        client = gemini_client(self._api_key())
        from google.genai import errors, types

        config = types.GenerateContentConfig(
            system_instruction=SYSTEM_INSTRUCTION,
            temperature=GENERATION_TEMPERATURE,
            response_mime_type="application/json",
            response_schema=RESPONSE_SCHEMA,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        try:
            response = client.models.generate_content(model=self._model_name, contents=prompt, config=config)
        except errors.APIError as error:
            raise api_error_to_briefing_error(error, self._model_name) from error
        except httpx.TimeoutException as error:
            raise BriefingError(504, "Gemini 응답 시간이 초과되었습니다. 다시 시도하세요.") from error
        except httpx.HTTPError as error:
            raise BriefingError(503, "Gemini 서버에 연결할 수 없습니다. 네트워크 상태를 확인하세요.") from error

        if not response.text:
            raise BriefingError(502, "Gemini가 안전 정책 등으로 응답을 생성하지 않았습니다.")
        return response.text


def ollama_endpoint() -> tuple[str, str]:
    base_url = os.getenv(OLLAMA_BASE_URL_ENV, "").strip() or OLLAMA_DEFAULT_BASE_URL
    model_name = os.getenv(OLLAMA_MODEL_ENV, "").strip() or OLLAMA_DEFAULT_MODEL
    return base_url.rstrip("/"), model_name


class OllamaProvider(BaseLLMProvider):
    """On-premise engine (skeleton): POST {base_url}/api/generate. Data never leaves the closed network."""

    provider_id = "ollama"

    def __init__(
        self,
        base_url: str | None = None,
        model_name: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ):
        default_url, default_model = ollama_endpoint()
        self._base_url = (base_url or default_url).rstrip("/")
        self._model_name = model_name or default_model
        self._transport = transport

    @property
    def model_label(self) -> str:
        return f"ollama/{self._model_name}"

    def _complete(self, prompt: str) -> str:
        payload = {
            "model": self._model_name,
            "system": SYSTEM_INSTRUCTION,
            "prompt": prompt,
            "stream": False,
            "format": RESPONSE_SCHEMA,
            "options": {"temperature": GENERATION_TEMPERATURE},
        }
        timeout = httpx.Timeout(OLLAMA_READ_TIMEOUT_SECONDS, connect=OLLAMA_CONNECT_TIMEOUT_SECONDS)
        try:
            with httpx.Client(timeout=timeout, transport=self._transport) as client:
                response = client.post(f"{self._base_url}{OLLAMA_GENERATE_PATH}", json=payload)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.InvalidURL) as error:
            raise LocalLLMConnectionError(self._base_url) from error
        except httpx.TimeoutException as error:
            raise BriefingError(504, "로컬 LLM 응답 시간이 초과되었습니다. 더 작은 모델을 사용하거나 다시 시도하세요.") from error
        except httpx.HTTPError as error:
            raise LocalLLMConnectionError(self._base_url) from error

        return self._answer_text(response)

    def _answer_text(self, response: httpx.Response) -> str:
        if response.status_code == 404:
            raise BriefingError(502, f"로컬 LLM 모델 '{self._model_name}'을(를) 찾을 수 없습니다. `ollama pull {self._model_name}`을 실행하세요.")
        if response.status_code >= 400:
            logger.warning("Ollama returned HTTP %d", response.status_code)
            raise BriefingError(502, f"로컬 LLM이 오류를 반환했습니다 (HTTP {response.status_code}).")
        try:
            answer = response.json().get("response")
        except (ValueError, AttributeError) as error:
            raise BriefingError(502, "로컬 LLM 응답을 해석할 수 없습니다.") from error
        if not isinstance(answer, str) or not answer.strip():
            raise BriefingError(502, "로컬 LLM이 응답을 생성하지 않았습니다.")
        return answer


PROVIDER_FACTORIES: dict[str, Callable[[RuntimeSettings], BaseLLMProvider]] = {
    GeminiProvider.provider_id: lambda settings: GeminiProvider(settings.ai_model),
    OllamaProvider.provider_id: lambda settings: OllamaProvider(),
}


def create_llm_provider(settings: RuntimeSettings) -> BaseLLMProvider:
    """Engine selected in Settings. Called per request, so a saved change applies to the next analysis."""
    factory = PROVIDER_FACTORIES.get(settings.ai_provider)
    if factory is None:
        raise BriefingError(500, "알 수 없는 AI 분석 엔진입니다. Settings에서 엔진을 다시 선택하세요.")
    return factory(settings)


def local_llm_info() -> dict[str, str]:
    base_url, model_name = ollama_endpoint()
    return {"base_url": base_url, "model": model_name}
