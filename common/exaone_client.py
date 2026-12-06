"""
EXAONE (LG AI Research) client — OpenAI-compatible chat-completions transport.

Same call contract as ``common.glm_client.GlmClient`` and
``common.claude_client.ClaudeClient`` (``analyze`` / ``analyze_with_context``
returning the assistant text), so every existing ClaudeClient call site can
route to EXAONE without changes: the AI Copilot (``/api/ai/assist``), AI Fix,
and the per-domain ``_ask_llm`` helpers.

K-EXAONE 2.5 (``k-exaone_v2.5``) is served at ``https://api.exaone.ai/v1``
(docs.exaone.ai) with ``Authorization: Bearer <key>`` and an OpenAI-compatible
request/response shape — so this is a thin httpx transport, no SDK required.

Honesty preserved: an auth failure raises with the provider's message so the
caller surfaces it (the copilot shows the exact reason and falls back to the
prompt — it never fabricates an answer).
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable, Dict, List, Optional

import httpx

from config import settings

logger = logging.getLogger("ExaoneClient")

_RETRYABLE = (httpx.TimeoutException, httpx.TransportError)

# Minimum completion budget. Reasoning tokens are INCLUDED in max_tokens and
# thinking cannot be disabled, so tiny budgets would be fully consumed by
# reasoning and yield empty content.
_REASONING_FLOOR = 1024


class ExaoneClient:
    def __init__(self, api_key: str = "", base_url: str = "", model: str = ""):
        self.api_key = api_key or settings.EXAONE_API_KEY
        self.base_url = (base_url or settings.EXAONE_BASE_URL).rstrip("/")
        self.model = model or settings.EXAONE_MODEL
        self.provider = "exaone"

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    # -- public contract (mirrors GlmClient / ClaudeClient) -------------------
    def analyze(self, system_prompt: str, user_prompt: str,
                max_tokens: int = 8192,
                response_format: Optional[Dict] = None) -> str:
        messages: List[Dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})
        return self._send_request(messages, max_tokens, response_format)

    def analyze_with_context(self, messages: List[Dict[str, str]],
                             system_prompt: str = "",
                             max_tokens: int = 8192,
                             response_format: Optional[Dict] = None) -> str:
        payload_msgs: List[Dict[str, str]] = []
        if system_prompt:
            payload_msgs.append({"role": "system", "content": system_prompt})
        payload_msgs.extend(messages)
        return self._send_request(payload_msgs, max_tokens, response_format)

    # -- transport -------------------------------------------------------------
    # Mission-console hook (dast_guard.missions): when a scan/exploration run
    # binds a mission, the server sets this to a callable receiving the
    # provider-reported usage dict. Provider-reported only — no estimation.
    usage_listener: Optional[Callable[[Dict[str, Any]], None]] = None

    def _emit_usage(self, usage: Dict[str, Any]) -> None:
        listener = type(self).usage_listener
        if not listener or not usage:
            return
        try:
            details = usage.get("prompt_tokens_details") or {}
            listener({
                "model": self.model,
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "cached_tokens": details.get("cached_tokens"),
            })
        except Exception:                    # accounting must never break a call
            pass

    def _send_request(self, messages: List[Dict[str, Any]], max_tokens: int,
                      response_format: Optional[Dict]) -> str:
        if not self.available:
            raise RuntimeError(
                "EXAONE_API_KEY is not set — no EXAONE backend configured")
        # K-EXAONE 2.5 is a hybrid-reasoning model: thinking is ALWAYS on
        # (docs.exaone.ai: enable_thinking is implicit true), reasoning burns
        # the max_tokens budget (reasoning is INCLUDED in max_tokens), and the
        # default reasoning_effort is "max". These call sites want the direct
        # advisory text, so reasoning runs at the lowest level with a budget
        # floor — otherwise short budgets (e.g. the 16-token connection ping)
        # return EMPTY content with nothing left after reasoning.
        limit_tokens = max(min(max_tokens, settings.MAX_TOKENS), _REASONING_FLOOR)
        body: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": limit_tokens,
            "reasoning_effort": "low",
        }
        if response_format and response_format.get("type") == "json_object":
            # Keep the same prompt-side instruction the Anthropic path uses so
            # JSON stays clean even if the provider ignores response_format.
            instruction = ("IMPORTANT: Respond with ONLY a single valid JSON "
                           "object. Do not include any prose, explanation, or "
                           "markdown code fences before or after the JSON.")
            body["messages"] = [
                ({"role": m["role"],
                  "content": (str(m["content"]) + "\n\n" + instruction)
                  if m.get("role") == "system" else m["content"]})
                for m in messages
            ]
            body["response_format"] = {"type": "json_object"}

        headers = {"Authorization": f"Bearer {self.api_key}",
                   "Content-Type": "application/json"}
        url = f"{self.base_url}/chat/completions"
        retries = 2              # the free K-EXAONE tier answers 429 when the
        wait = 2.0               # shared service is busy — back off and retry
        t0 = time.time()
        while True:
            try:
                logger.info("Sending request to EXAONE (%s)…", self.model)
                resp = httpx.post(url, json=body, headers=headers, timeout=90.0)
                if resp.status_code in (429, 500, 502, 503, 504) and retries > 0:
                    retries -= 1
                    time.sleep(wait)
                    wait = min(wait * 2.5, 8.0)
                    continue
                if resp.status_code >= 400:
                    # surface the provider's own words (auth errors included) —
                    # the copilot shows this verbatim instead of guessing
                    raise RuntimeError(
                        f"EXAONE API error {resp.status_code}: {resp.text[:300]}")
                data = resp.json()
                text = str(((data.get("choices") or [{}])[0]
                            .get("message") or {}).get("content") or "")
                usage = data.get("usage") or {}
                logger.info("[EXAONE Log] model=%s in=%s out=%s latency=%.2fs",
                            self.model, usage.get("prompt_tokens"),
                            usage.get("completion_tokens"), time.time() - t0)
                self._emit_usage(usage)
                if response_format and response_format.get("type") == "json_object":
                    stripped = text.strip().removeprefix("```json") \
                        .removeprefix("```").removesuffix("```").strip()
                    try:
                        json.loads(stripped)
                        text = stripped
                    except json.JSONDecodeError:
                        logger.warning("EXAONE returned invalid JSON once — retrying")
                        if retries > 0:
                            retries -= 1
                            time.sleep(0.5)
                            continue
                        raise
                return text
            except _RETRYABLE as exc:
                if retries > 0:
                    retries -= 1
                    time.sleep(1.0)
                    continue
                raise RuntimeError(f"EXAONE transport failed: {exc}") from exc
