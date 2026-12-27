"""OpenAI-compatible LLM provider abstraction (OpenRouter default).

Handles missing config, timeouts, HTTP 401/402/403/404/429/500 errors, safe retries,
and strict secret redaction. Never invents API keys or claims LLM output when unavailable.
"""
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional
import httpx
from app.core.config import Settings, get_settings
from app.core.logging import redact_secrets

logger = logging.getLogger(__name__)


RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


@dataclass
class LLMResult:
    ok: bool
    content: str = ""
    parsed_json: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    status_code: Optional[int] = None
    latency_ms: int = 0
    provider: str = ""
    model: str = ""
    mode: str = "deterministic_fallback"  # "llm" or "deterministic_fallback"


def _describe_http_error(status_code: int, provider: str, model: str, body_text: str) -> str:
    snippet = redact_secrets(body_text or "")[:200]
    if status_code == 401:
        return f"Authentication failed (HTTP 401) for provider '{provider}'. Verify LLM_API_KEY."
    if status_code == 402:
        return f"Payment or credits required (HTTP 402) on provider '{provider}' account."
    if status_code == 403:
        return f"Access forbidden (HTTP 403) for provider '{provider}' / model '{model}'. Check key permissions."
    if status_code == 404:
        return f"Model or endpoint not found (HTTP 404) for model '{model}'. Verify LLM_BASE_URL and LLM_MODEL."
    if status_code == 429:
        return f"Rate limit exceeded (HTTP 429) on provider '{provider}'. Retry later or lower request volume."
    if status_code >= 500:
        return f"Upstream LLM provider error (HTTP {status_code}) on '{provider}'. {snippet}".strip()
    return f"LLM API returned HTTP {status_code}: {snippet}".strip()


def _extract_json_block(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    cleaned = text.strip()
    try:
        data = json.loads(cleaned)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        pass
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if match:
        try:
            data = json.loads(match.group(1))
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(cleaned[start : end + 1])
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            pass
    return None


class LLMProviderClient:
    def __init__(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
        temperature: Optional[float] = None,
    ):
        settings: Settings = get_settings()
        self.provider = (provider if provider is not None else settings.LLM_PROVIDER).strip() or "openrouter"
        self.api_key = (api_key if api_key is not None else settings.LLM_API_KEY).strip()
        self.base_url = (base_url if base_url is not None else settings.LLM_BASE_URL).strip().rstrip("/")
        self.model = (model if model is not None else settings.LLM_MODEL).strip()
        self.timeout_seconds = timeout_seconds if timeout_seconds is not None else settings.LLM_TIMEOUT_SECONDS
        self.max_retries = max_retries if max_retries is not None else settings.LLM_MAX_RETRIES
        self.temperature = temperature if temperature is not None else settings.LLM_TEMPERATURE

    def validate_config(self) -> Optional[str]:
        if not self.api_key:
            return "LLM_API_KEY is not configured. Running in deterministic fallback mode."
        if not self.base_url or not (self.base_url.startswith("http://") or self.base_url.startswith("https://")):
            return "LLM_BASE_URL is missing or malformed (must start with http:// or https://)."
        if not self.model:
            return "LLM_MODEL is not configured. Set a valid model identifier in .env."
        return None

    @property
    def is_configured(self) -> bool:
        return self.validate_config() is None

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if "openrouter.ai" in self.base_url.lower():
            headers["HTTP-Referer"] = "https://sentinelai.local"
            headers["X-Title"] = "SentinelAI 2.0 SOC"
        return headers

    def chat_completion(
        self,
        system_prompt: str,
        user_prompt: str,
        expect_json: bool = False,
        max_tokens: int = 900,
    ) -> LLMResult:
        config_error = self.validate_config()
        if config_error:
            return LLMResult(
                ok=False,
                error=config_error,
                provider=self.provider,
                model=self.model,
                mode="deterministic_fallback",
            )

        endpoint = f"{self.base_url}/chat/completions"
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": max_tokens,
        }
        if expect_json and "openrouter.ai" not in self.base_url.lower():
            payload["response_format"] = {"type": "json_object"}

        attempts = max(1, int(self.max_retries) + 1)
        last_error = "Unknown LLM error."
        last_status: Optional[int] = None
        start_total = time.monotonic()

        for attempt in range(attempts):
            try:
                with httpx.Client(timeout=self.timeout_seconds) as client:
                    resp = client.post(endpoint, headers=self._headers(), json=payload)
                last_status = resp.status_code

                if resp.status_code == 200:
                    data = resp.json()
                    choices = data.get("choices") or []
                    if not choices:
                        return LLMResult(
                            ok=False,
                            error="LLM response contained no choices.",
                            status_code=200,
                            latency_ms=int((time.monotonic() - start_total) * 1000),
                            provider=self.provider,
                            model=self.model,
                            mode="deterministic_fallback",
                        )
                    content = str(choices[0].get("message", {}).get("content", "")).strip()
                    parsed = _extract_json_block(content) if expect_json else None
                    return LLMResult(
                        ok=True,
                        content=content,
                        parsed_json=parsed,
                        status_code=200,
                        latency_ms=int((time.monotonic() - start_total) * 1000),
                        provider=self.provider,
                        model=self.model,
                        mode="llm",
                    )

                last_error = _describe_http_error(resp.status_code, self.provider, self.model, resp.text)
                if resp.status_code not in RETRYABLE_STATUS_CODES or attempt == attempts - 1:
                    break
                time.sleep(min(2.0, 0.4 * (2 ** attempt)))

            except httpx.TimeoutException:
                last_error = f"LLM request timed out after {self.timeout_seconds}s."
                if attempt == attempts - 1:
                    break
                time.sleep(0.3)
            except httpx.RequestError as exc:
                last_error = f"Network error contacting LLM provider '{self.provider}': {redact_secrets(str(exc))}"
                if attempt == attempts - 1:
                    break
                time.sleep(0.3)
            except (ValueError, KeyError) as exc:
                last_error = f"Malformed JSON response from LLM provider: {redact_secrets(str(exc))}"
                break

        logger.warning("LLM call failed (%s/%s): %s", self.provider, self.model, redact_secrets(last_error))
        return LLMResult(
            ok=False,
            error=redact_secrets(last_error),
            status_code=last_status,
            latency_ms=int((time.monotonic() - start_total) * 1000),
            provider=self.provider,
            model=self.model,
            mode="deterministic_fallback",
        )

    def test_connection(self) -> LLMResult:
        return self.chat_completion(
            system_prompt="You are a connectivity probe. Reply with exactly: OK",
            user_prompt="Ping",
            expect_json=False,
            max_tokens=16,
        )
