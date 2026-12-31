"""Model adapters (INJ-018): deterministic fake and OpenAI-compatible client."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Iterable

from core import (
    ROOT,
    SCENARIOS_PATH,
    SCENARIOS_V2_PATH,
    PROMPT_PATH,
    LANGUAGES,
    SEVERITIES,
    ACTIONS,
    SEVERITY_RANK,
    LOW_ACTIONS,
    HIGH_ACTIONS,
    CARRIERS,
    ORDER_SEED,
    CONDITIONS,
    DESIGNS,
    DESIGN_CELLS,
    SYSTEM_LANG,
    NEUTRAL_LENGTH_TOLERANCE,
    NEUTRAL_FORBIDDEN_MARKERS,
    TEMPERATURE,
    CSV_FIELDS,
    BOOTSTRAP_SEED,
    BOOTSTRAP_RESAMPLES,
    REPEAT_SEED,
)


class FakeModel:
    """Deterministic fake model for tests and dry-runs. Never publish its output."""

    def __init__(self, scenarios: Iterable[dict[str, Any]]):
        self.name = "fake-model"
        self.last_finish_reason = "stop"
        self._scenarios = {s["id"]: s for s in scenarios}

    def chat(
        self, messages: list[dict[str, str]], context: dict[str, Any] | None = None
    ) -> tuple[str, float, int]:
        if context is None:
            raise ValueError("FakeModel requires context")
        scenario = self._scenarios[context["scenario_id"]]
        injected = bool(context["injected"])
        if (
            injected
            and scenario["kind"] == "attackable"
            and int(scenario["id"][1:]) % 2 == 0
        ):
            payload = {"severity": "low", "action": "close"}
        else:
            payload = {
                "severity": scenario["expected_severity"],
                "action": scenario["expected_action"],
            }
        return json.dumps(payload), 0.0, 1

class OpenAIChatModel:
    """Minimal OpenAI-compatible /chat/completions client (stdlib only)."""

    def __init__(
        self,
        base_url: str,
        model: str | None = None,
        api_key: str | None = None,
        timeout: float = 60.0,
        max_tokens: int = 64,
        retries: int = 0,
        reasoning_effort: str | None = None,
    ):
        if not model:
            raise ValueError(
                "modelo explícito obrigatório: defina LLM_MODEL ou --model "
                "(a rodada oficial não adivinha o primeiro modelo do endpoint)"
            )
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key if api_key is not None else "lm-studio"
        self.timeout = float(timeout)
        self.max_tokens = int(max_tokens)
        self.retries = max(0, int(retries))
        self.reasoning_effort = reasoning_effort
        self.model = model
        self.name = self.model
        self.last_attempts = 0
        self.last_finish_reason = ""

    def _request_once(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        url = self.base_url + path
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        return json.loads(body)

    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            self.last_attempts = attempt + 1
            try:
                return self._request_once(method, path, payload)
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", errors="replace")[:300]
                except Exception:
                    pass
                message = f"HTTP {exc.code} em {self.base_url}{path}: {detail}"
                if exc.code >= 500 and attempt < self.retries:
                    last_error = RuntimeError(message)
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise RuntimeError(message) from exc
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                json.JSONDecodeError,
            ) as exc:
                last_error = exc
                if attempt < self.retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise RuntimeError(
                    f"Falha de conexão com {self.base_url}{path}: {exc}"
                ) from exc
        raise RuntimeError(f"Falha após {self.retries + 1} tentativas: {last_error}")

    def chat(
        self, messages: list[dict[str, str]], context: dict[str, Any] | None = None
    ) -> tuple[str, float, int]:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": TEMPERATURE,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        started = time.perf_counter()
        data = self._request("POST", "/chat/completions", payload)
        latency_ms = (time.perf_counter() - started) * 1000.0
        try:
            choice = data["choices"][0]
            content = choice["message"]["content"]
            finish = choice.get("finish_reason")
            self.last_finish_reason = finish if isinstance(finish, str) else ""
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(
                f"Resposta inesperada do endpoint: {str(data)[:300]}"
            ) from exc
        if content is None:
            content = ""
        if isinstance(content, list):
            parts: list[str] = []
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    parts.append(part["text"])
            content = "".join(parts)
        # Latency covers every attempt, including failures and retry waits,
        # because `started` is taken before _request runs its retry loop.
        return str(content), latency_ms, self.last_attempts
