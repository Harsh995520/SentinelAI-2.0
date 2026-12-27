from unittest.mock import MagicMock, patch
import httpx
from app.services.llm_provider import LLMProviderClient


def test_missing_config_returns_clear_fallback():
    client = LLMProviderClient(provider="openrouter", api_key="", base_url="https://openrouter.ai/api/v1", model="")
    res = client.chat_completion("sys", "user")
    assert res.ok is False
    assert res.mode == "deterministic_fallback"
    assert "LLM_API_KEY" in (res.error or "")


def test_llm_http_error_handling_never_leaks_key():
    secret = "sk-or-v1-SUPERSECRETKEY99999"
    for code, expected in [(401, "401"), (402, "402"), (403, "403"), (404, "404"), (429, "429"), (500, "500")]:
        mock_resp = MagicMock()
        mock_resp.status_code = code
        mock_resp.text = f"error using {secret}"

        with patch("app.services.llm_provider.httpx.Client") as mock_client_cls:
            mock_instance = mock_client_cls.return_value.__enter__.return_value
            mock_instance.post.return_value = mock_resp
            client = LLMProviderClient(
                provider="openrouter",
                api_key=secret,
                base_url="https://openrouter.ai/api/v1",
                model="test/model",
                max_retries=0,
            )
            res = client.chat_completion("sys", "usr")
            assert res.ok is False
            assert res.status_code == code
            assert expected in (res.error or "")
            assert secret not in (res.error or "")


def test_llm_timeout_handled_gracefully():
    with patch("app.services.llm_provider.httpx.Client") as mock_client_cls:
        mock_instance = mock_client_cls.return_value.__enter__.return_value
        mock_instance.post.side_effect = httpx.TimeoutException("timed out")
        client = LLMProviderClient(
            provider="openrouter",
            api_key="sk-test-key-123456",
            base_url="https://openrouter.ai/api/v1",
            model="test/model",
            max_retries=0,
        )
        res = client.chat_completion("sys", "usr")
        assert res.ok is False
        assert "timed out" in (res.error or "").lower()


def test_llm_success_parses_json_and_masks_key_in_api(client, analyst_headers):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "choices": [{"message": {"content": '```json\n{"summary":"Valid finding"}\n```'}}]
    }
    with patch("app.services.llm_provider.httpx.Client") as mock_client_cls:
        mock_instance = mock_client_cls.return_value.__enter__.return_value
        mock_instance.post.return_value = mock_resp
        llm = LLMProviderClient(
            provider="openrouter",
            api_key="sk-or-v1-abcd1234efgh",
            base_url="https://openrouter.ai/api/v1",
            model="openai/gpt-4o-mini",
        )
        res = llm.chat_completion("sys", "usr", expect_json=True)
        assert res.ok is True
        assert res.mode == "llm"
        assert res.parsed_json == {"summary": "Valid finding"}

    status_res = client.get("/api/v1/settings/llm", headers=analyst_headers)
    assert status_res.status_code == 200
    assert "sk-or-v1-abcd1234efgh" not in status_res.text
