"""LLM gateway: one OpenAI-compatible client for several free providers.

Features
- Provider failover: if one provider hits its rate limit or errors, the next one is tried.
- Client-side rate limiting per provider (free tiers allow only a few requests per minute).
- Retries with exponential backoff on 429 / 5xx errors.
- A small SQLite cache so the same request is never paid for twice.
- Model auto-resolve: if the configured model name is not offered, a close match is picked.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

PROVIDERS: dict[str, dict] = {
    "gemini": {
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key_env": "GEMINI_API_KEY",
        "model_env": "GEMINI_MODEL",
        "default_model": "gemini-3.1-flash-lite",
        "prefer": ["flash-lite", "flash"],
        "rpm": 10,
    },
    "groq": {
        "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "key_env": "GROQ_API_KEY",
        "model_env": "GROQ_MODEL",
        "default_model": "llama-3.3-70b-versatile",
        "prefer": ["llama-3.3-70b", "llama", "gpt-oss", "qwen"],
        "rpm": 25,
    },
    "cerebras": {
        "label": "Cerebras",
        "base_url": "https://api.cerebras.ai/v1",
        "key_env": "CEREBRAS_API_KEY",
        "model_env": "CEREBRAS_MODEL",
        "default_model": "gpt-oss-120b",
        "prefer": ["gpt-oss", "llama", "qwen"],
        "rpm": 5,
    },
    "openrouter": {
        "label": "OpenRouter (free models)",
        "base_url": "https://openrouter.ai/api/v1",
        "key_env": "OPENROUTER_API_KEY",
        "model_env": "OPENROUTER_MODEL",
        "default_model": "meta-llama/llama-3.3-70b-instruct:free",
        "prefer": [":free"],
        "rpm": 15,
    },
}


class LLMError(RuntimeError):
    """Raised when no provider could answer."""


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    latency_s: float
    cached: bool = False


@dataclass
class Route:
    provider: str
    model: str
    api_key: str
    rpm: int
    _client: object = field(default=None, repr=False)
    _last_call: float = field(default=0.0, repr=False)
    _resolved: bool = field(default=False, repr=False)

    @property
    def client(self):
        if self._client is None:
            from openai import OpenAI

            self._client = OpenAI(
                api_key=self.api_key,
                base_url=PROVIDERS[self.provider]["base_url"],
                timeout=60,
                max_retries=0,
            )
        return self._client

    def list_models(self) -> list[str]:
        return sorted(m.id.removeprefix("models/") for m in self.client.models.list())

    def resolve_model(self) -> str:
        """Keep the configured model if offered; otherwise pick the closest preferred one."""
        if self._resolved:
            return self.model
        self._resolved = True
        try:
            available = self.list_models()
        except Exception:
            return self.model
        if not available or self.model in available:
            return self.model
        for pattern in PROVIDERS[self.provider]["prefer"]:
            hits = [m for m in available if pattern in m and "image" not in m and "tts" not in m
                    and "embed" not in m and "audio" not in m and "live" not in m]
            if hits:
                stable = [m for m in hits if "preview" not in m and "exp" not in m]
                self.model = (stable or hits)[-1]
                return self.model
        return self.model


class _Cache:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS cache (k TEXT PRIMARY KEY, v TEXT)")

    def get(self, key: str) -> dict | None:
        with self._lock, sqlite3.connect(self.path) as db:
            row = db.execute("SELECT v FROM cache WHERE k=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key: str, value: dict) -> None:
        with self._lock, sqlite3.connect(self.path) as db:
            db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?)", (key, json.dumps(value)))


def _is_retryable(exc: Exception) -> bool:
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(getattr(exc, "response", None), "status_code", None)
    if status in (408, 409, 425, 429, 500, 502, 503, 504):
        return True
    name = type(exc).__name__
    return name in {"APITimeoutError", "APIConnectionError", "RateLimitError", "InternalServerError"}


class LLMGateway:
    """Routes chat requests to providers in priority order, with failover."""

    def __init__(self, routes: list[Route], cache_path: str | Path | None = ".cache/llm_cache.sqlite",
                 max_retries: int = 3, budget: int | None = None, daily_cap: int | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        if not routes:
            raise LLMError("No LLM provider configured.")
        self.routes = routes
        self.cache = _Cache(cache_path) if cache_path else None
        self.max_retries = max_retries
        self.budget = budget          # max live (non-cached) calls, protects a shared free key
        self.live_calls = 0
        self.daily_cap = daily_cap    # max live calls per UTC day across ALL visitors (needs cache)
        self._sleep = sleep
        self._lock = threading.Lock()

    @property
    def description(self) -> str:
        return " -> ".join(f"{r.provider}:{r.model}" for r in self.routes)

    def _throttle(self, route: Route) -> None:
        gap = 60.0 / max(route.rpm, 1)
        wait = route._last_call + gap - time.monotonic()
        if wait > 0:
            self._sleep(wait)
        route._last_call = time.monotonic()

    def chat(self, messages: list[dict], temperature: float = 0.0, max_tokens: int = 700,
             prefer: int = 0) -> LLMResult:
        """Send messages. `prefer` rotates which route is tried first (spreads load)."""
        order = self.routes[prefer % len(self.routes):] + self.routes[:prefer % len(self.routes)]
        keyed = []
        for route in order:                      # 1) any cached answer, from any provider, is free
            model = route.resolve_model()
            key = hashlib.sha256(json.dumps(
                [route.provider, model, messages, temperature, max_tokens], sort_keys=True
            ).encode()).hexdigest()
            if self.cache and (hit := self.cache.get(key)):
                return LLMResult(hit["text"], route.provider, model, 0.0, cached=True)
            keyed.append((route, model, key))
        if self.budget is not None and self.live_calls >= self.budget:
            raise LLMError("Live-call budget for this session is used up. "
                           "Add your own free API key in the sidebar to keep testing.")
        day_key = "calls:" + time.strftime("%Y-%m-%d", time.gmtime())
        if self.daily_cap is not None and self.cache:
            if (self.cache.get(day_key) or {}).get("n", 0) >= self.daily_cap:
                raise LLMError("The shared demo key reached today's limit. Add your own free "
                               "API key in the sidebar, or try again tomorrow.")
        errors = []
        for route, model, key in keyed:          # 2) live call, with retries, then failover
            mt = max_tokens
            for attempt in range(self.max_retries + 1):
                with self._lock:
                    self._throttle(route)
                start = time.monotonic()
                try:
                    resp = route.client.chat.completions.create(
                        model=model, messages=messages, temperature=temperature,
                        max_tokens=mt,
                    )
                    text = (resp.choices[0].message.content or "").strip()
                    latency = time.monotonic() - start
                    if not text and attempt < self.max_retries:
                        mt *= 2      # "thinking" models can use the whole budget before answering
                        continue
                    self.live_calls += 1
                    if self.cache:
                        self.cache.put(key, {"text": text})
                        if self.daily_cap is not None:
                            n = (self.cache.get(day_key) or {}).get("n", 0)
                            self.cache.put(day_key, {"n": n + 1})
                    return LLMResult(text, route.provider, model, latency)
                except Exception as exc:  # noqa: BLE001 - provider SDKs raise many types
                    if _is_retryable(exc) and attempt < self.max_retries:
                        self._sleep(min(2 ** attempt * 4, 30))
                        continue
                    errors.append(f"{route.provider}: {type(exc).__name__}: {str(exc)[:160]}")
                    break
        raise LLMError("All providers failed. " + " | ".join(errors))


def routes_from_settings(get: Callable[[str], str | None], order: list[str] | None = None) -> list[Route]:
    """Build routes from any key/value source (env vars, Streamlit secrets, a dict)."""
    order = order or list(PROVIDERS)
    routes = []
    for name in order:
        cfg = PROVIDERS[name]
        key = get(cfg["key_env"])
        if key:
            routes.append(Route(name, get(cfg["model_env"]) or cfg["default_model"], key, cfg["rpm"]))
    return routes


def gateway_from_env(**kwargs) -> LLMGateway:
    return LLMGateway(routes_from_settings(os.environ.get), **kwargs)
