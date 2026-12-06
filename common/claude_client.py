import json
import logging
import time
from typing import List, Dict, Any, Optional
try:
    import anthropic
except ImportError:  # optional; only the Claude lane needs it
    anthropic = None
from config import settings

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ClaudeClient")

class ClaudeClient:
    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(ClaudeClient, cls).__new__(cls, *args, **kwargs)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        # OpenAI-compatible backends take priority when configured: one backend
        # serves every call site (copilot, pentest recommend/analyze, _ask_llm
        # helpers) through this same interface. Priority: EXAONE (LG AI
        # Research — the platform's MAIN backend per 2026-11-14 operator
        # decision), then GLM, then the Anthropic Claude key.
        self.provider = "claude"
        self.glm = None
        self.exaone = None
        if getattr(settings, "EXAONE_API_KEY", ""):
            from common.exaone_client import ExaoneClient
            self.exaone = ExaoneClient()
            self.provider = "exaone"
            self.client = self.exaone
            self.model = settings.EXAONE_MODEL
            self._initialized = True
            return
        if getattr(settings, "GLM_API_KEY", ""):
            from common.glm_client import GlmClient
            self.glm = GlmClient()
            self.provider = "glm"
            # call sites check `client.client` for availability — hand them the
            # GLM backend as the live transport handle
            self.client = self.glm
            self.model = settings.GLM_MODEL
            self._initialized = True
            return
        # If API key is empty, the client will fail to instantiate, but we let it fail or log a warning.
        self.api_key = settings.ANTHROPIC_API_KEY
        if not self.api_key:
            logger.warning("ANTHROPIC_API_KEY is not set. Claude API calls will fail.")
            self.client = None
        else:
            if anthropic is None:
                raise RuntimeError("the 'anthropic' package is required for the"
                                   " Claude lane (pip install anthropic)")
            self.client = anthropic.Anthropic(api_key=self.api_key)
        self.model = settings.CLAUDE_MODEL
        self._initialized = True

    @classmethod
    def reconfigure(cls) -> "ClaudeClient":
        """Rebuild the singleton from the CURRENT settings (used by the AI key
        API so a freshly pasted key works without a server restart)."""
        cls._instance = None
        return cls()

    def analyze(self, system_prompt: str, user_prompt: str, max_tokens: int = 8192, response_format: Optional[Dict] = None) -> str:
        """
        Sends a request to Claude. If response_format is set (e.g. {"type": "json_object"}), it will enforce it.
        """
        if not self.client:
            logger.error("Claude client not initialized (missing API key). Returning empty response.")
            return "{}"

        messages = [{"role": "user", "content": user_prompt}]
        return self._send_request(system_prompt, messages, max_tokens, response_format)

    def analyze_with_context(self, messages: List[Dict[str, str]], system_prompt: str = "", max_tokens: int = 8192, response_format: Optional[Dict] = None) -> str:
        """
        Sends a multi-turn conversation context to Claude.
        """
        if not self.client:
            logger.error("Claude client not initialized (missing API key). Returning empty response.")
            return "{}"

        return self._send_request(system_prompt, messages, max_tokens, response_format)

    def _send_request(self, system_prompt: str, messages: List[Dict[str, str]], max_tokens: int = 8192, response_format: Optional[Dict] = None) -> str:
        if self.glm is not None:
            glm_msgs = (([{"role": "system", "content": system_prompt}]
                         if system_prompt else []) + list(messages))
            return self.glm._send_request(glm_msgs, max_tokens, response_format)
        if self.exaone is not None:
            ex_msgs = (([{"role": "system", "content": system_prompt}]
                        if system_prompt else []) + list(messages))
            return self.exaone._send_request(ex_msgs, max_tokens, response_format)
        t0 = time.time()
        
        # Configure model and max tokens
        model = settings.CLAUDE_MODEL
        # Claude 3.5 Sonnet supports up to 8192 output tokens.
        limit_tokens = min(max_tokens, settings.MAX_TOKENS)

        # The Anthropic Messages API has no `response_format` parameter (that is an
        # OpenAI concept). To coerce JSON we instruct the model in the system prompt
        # and validate/parse the returned text below.
        system = system_prompt
        if response_format and response_format.get("type") == "json_object":
            json_instruction = (
                "IMPORTANT: Respond with ONLY a single valid JSON object. "
                "Do not include any prose, explanation, or markdown code fences "
                "before or after the JSON."
            )
            system = f"{system}\n\n{json_instruction}" if system else json_instruction

        kwargs = {
            "model": model,
            "max_tokens": limit_tokens,
            "messages": messages
        }
        if system:
            kwargs["system"] = system

        retries = 1
        while retries >= 0:
            try:
                logger.info(f"Sending request to Claude ({model})...")
                response = self.client.messages.create(**kwargs)
                
                # Log usage details
                input_tokens = response.usage.input_tokens
                output_tokens = response.usage.output_tokens
                latency = time.time() - t0
                
                logger.info(f"[Claude Log] Input Tokens: {input_tokens} | Output Tokens: {output_tokens} | Latency: {latency:.2f}s")
                
                text_content = "".join([block.text for block in response.content if hasattr(block, "text")])
                
                # If JSON was expected, validate parsing
                if response_format and response_format.get("type") == "json_object":
                    try:
                        json.loads(text_content)
                    except json.JSONDecodeError as je:
                        if retries > 0:
                            logger.warning(f"Claude returned invalid JSON. Retrying once... Error: {je}")
                            retries -= 1
                            continue
                        else:
                            logger.error(f"Claude returned invalid JSON on final retry. Content: {text_content[:200]}")
                            raise je
                
                return text_content
                
            except Exception as e:
                logger.error(f"Claude API request failed: {e}")
                if retries > 0:
                    logger.info("Retrying Claude API call...")
                    retries -= 1
                    time.sleep(1)
                else:
                    raise e
        return "{}"
