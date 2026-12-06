"""
GLM (Z.ai) client — OpenAI-compatible chat-completions transport.

Same call contract as ``common.claude_client.ClaudeClient`` (``analyze`` /
``analyze_with_context`` returning the assistant text), so every existing
ClaudeClient call site can route to GLM without changes: the AI Copilot
(``/api/ai/assist``), the pentest workflow recommend/analyze hooks, and the
per-TC ``_ask_llm`` helpers.

Honesty preserved: an auth failure raises with the provider's message so the
caller surfaces it (the copilot shows the exact reason and falls back to the
prompt — it never fabricates an answer).
"""
from __future__ import annotations

import json
import re
import logging
import time
from typing import Any, Callable, Dict, List, Optional

import httpx

from config import settings

logger = logging.getLogger("GlmClient")

_RETRYABLE = (httpx.TimeoutException, httpx.TransportError)


def _menu_base_url() -> str:
    """The base URL selected through the ⚙ LLM menu (llm_providers._active), if
    any. A GLM Coding Plan (Start/Pro) subscription key is endpoint-bound —
    pointing it at the standard paas endpoint fails auth — so the menu choice
    must flow into EVERY call path (copilot, AI fix, claude_client routing)."""
    try:
        from common import llm_providers as lp
        return lp.active_glm_base_url()
    except Exception:
        return ""


class GlmClient:
    def __init__(self, api_key: str = "", base_url: str = "", model: str = ""):
        self.api_key = api_key or settings.GLM_API_KEY
        self.base_url = (base_url or _menu_base_url() or
                         settings.GLM_BASE_URL).rstrip("/")
        self.model = model or settings.GLM_MODEL
        self.provider = "glm"

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    # -- public contract (mirrors ClaudeClient) ------------------------------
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
                "GLM_API_KEY is not set — no GLM backend configured")
        limit_tokens = min(max_tokens, settings.MAX_TOKENS)
        body: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": limit_tokens,
        }
        system_text = " ".join(m["content"] for m in messages
                               if m.get("role") == "system")
        if response_format and response_format.get("type") == "json_object":
            # GLM honours response_format, but keep the same prompt-side
            # instruction the Anthropic path uses so JSON stays clean either way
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
        # Hybrid-reasoning GLM models (4.5+/5.x) burn max_tokens on thinking and
        # can return an EMPTY content for short budgets. These call sites want
        # the direct advisory text, so thinking is disabled. glm-5.3+ always
        # thinks and REJECTS "disabled" (code 1210: use low/high/max), so those
        # get thinking enabled at the lowest level with a bigger budget instead.
        body_variants = [body]
        if re.search(r"glm-5\.[3-9]", self.model):
            body_variants[0] = {**body, "thinking": {"type": "enabled", "level": "low"},
                                "max_tokens": max(int(body.get("max_tokens") or 0), 4096)}
        elif re.search(r"glm-(?:4\.[5-9]|5)", self.model):
            body_variants[0] = {**body, "thinking": {"type": "disabled"}}
            body_variants.append(body)
        retries = 1
        t0 = time.time()
        while True:
            try:
                logger.info("Sending request to GLM (%s)…", self.model)
                resp = httpx.post(url, json=body_variants[0], headers=headers,
                                  timeout=90.0)
                if resp.status_code == 400 and len(body_variants) > 1:
                    body_variants.pop(0)
                    continue
                if resp.status_code in (429, 500, 502, 503, 504) and retries > 0:
                    retries -= 1
                    time.sleep(1.0)
                    continue
                if resp.status_code >= 400:
                    # surface the provider's own words (auth errors included) —
                    # the copilot shows this verbatim instead of guessing
                    raise RuntimeError(
                        f"GLM API error {resp.status_code}: {resp.text[:300]}")
                data = resp.json()
                text = str(((data.get("choices") or [{}])[0]
                            .get("message") or {}).get("content") or "")
                usage = data.get("usage") or {}
                logger.info("[GLM Log] model=%s in=%s out=%s latency=%.2fs",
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
                        logger.warning("GLM returned invalid JSON once — retrying")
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
                raise RuntimeError(f"GLM transport failed: {exc}") from exc
