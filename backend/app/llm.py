"""Local LLM abstraction. Ollama is opt-in and has no cloud fallback."""
from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import json
from urllib.parse import urlparse
import httpx
from .config import DeploymentMode, Settings
from .embeddings import model_is_available

class LLMProviderError(RuntimeError): pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict | None  # None when the model sent something that is not a JSON object


@dataclass
class ToolTurn:
    """One model turn in a tool conversation.

    Messages are neutral dicts: {"role": "system"|"user"|"assistant"|"tool", "content": str}. An assistant message may carry
    "tool_calls": [{"id", "name", "arguments"}]; a tool message carries "tool_call_id" and "name". Each provider converts to its own wire format."""
    content: str
    calls: list[ToolCall] = field(default_factory=list)

class LLMProvider(ABC):
    name: str
    model: str
    @abstractmethod
    def generate(self, messages: list[dict[str, str]]) -> str: ...
    def availability(self) -> dict[str, object]: return {"available": True, "detail": "ready"}
    def stream(self, messages: list[dict[str, str]]): raise NotImplementedError
    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> ToolTurn: raise LLMProviderError(f"{self.name} does not support tool calling")

class OllamaLLMProvider(LLMProvider):
    name = "ollama"
    def __init__(self, endpoint: str, model: str, timeout_seconds: float, seed: int | None = None):
        self.endpoint, self.model, self.timeout_seconds = endpoint.rstrip("/"), model, timeout_seconds
        self.seed = seed
        self.last_stats: dict[str, int] | None = None  # token counts from the last generate(), when Ollama reports them
        if not model: raise LLMProviderError("CYBERSHADOW_LLM_MODEL must name an installed Ollama model")
    def _options(self) -> dict:
        options: dict[str, object] = {"temperature": 0}
        if self.seed is not None: options["seed"] = self.seed
        return options
    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> ToolTurn:
        wire = []
        for m in messages:
            if m["role"] == "assistant" and m.get("tool_calls"): wire.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": [{"function": {"name": c["name"], "arguments": c["arguments"]}} for c in m["tool_calls"]]})
            elif m["role"] == "tool": wire.append({"role": "tool", "content": m["content"], "tool_name": m["name"]})
            else: wire.append({"role": m["role"], "content": m["content"]})
        try:
            r = httpx.post(f"{self.endpoint}/api/chat", json={"model": self.model, "messages": wire, "tools": [{"type": "function", "function": t} for t in tools], "stream": False, "options": self._options()}, timeout=self.timeout_seconds)
            r.raise_for_status(); message = r.json().get("message") or {}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 400 and "tools" in exc.response.text.lower(): raise LLMProviderError(f"The model '{self.model}' does not support tool calling. Use a tool-capable model such as llama3.2 or qwen2.5.") from exc
            raise LLMProviderError(f"Ollama tool call failed: {exc}") from exc
        except httpx.HTTPError as exc: raise LLMProviderError(f"Ollama tool call failed: {exc}") from exc
        except ValueError as exc: raise LLMProviderError("Ollama returned an unreadable response") from exc
        calls = []
        for index, call in enumerate(message.get("tool_calls") or []):
            function = call.get("function") or {}; arguments = function.get("arguments")
            if isinstance(arguments, str):
                try: arguments = json.loads(arguments)
                except json.JSONDecodeError: arguments = None
            calls.append(ToolCall(id=f"call_{index}", name=str(function.get("name", "")), arguments=arguments if isinstance(arguments, dict) else None))
        return ToolTurn(content=(message.get("content") or "").strip(), calls=calls)
    def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            r = httpx.post(f"{self.endpoint}/api/chat", json={"model": self.model, "messages": messages, "stream": False, "options": self._options()}, timeout=self.timeout_seconds)
            r.raise_for_status(); payload = r.json(); answer = payload.get("message", {}).get("content", "").strip()
            self.last_stats = {key: payload[key] for key in ("eval_count", "eval_duration", "prompt_eval_count", "prompt_eval_duration") if isinstance(payload.get(key), int)} or None
        except httpx.HTTPError as exc: raise LLMProviderError(f"Ollama generation failed: {exc}") from exc
        if not answer: raise LLMProviderError("Ollama returned an empty response")
        return answer
    def availability(self) -> dict[str, object]:
        try:
            r = httpx.get(f"{self.endpoint}/api/tags", timeout=3); r.raise_for_status(); names = {m.get("name") for m in r.json().get("models", [])}
            ready = model_is_available(self.model, names)
            return {"available": ready, "detail": "ready" if ready else f"model '{self.model}' is not installed"}
        except httpx.HTTPError as exc: return {"available": False, "detail": f"Ollama unavailable: {exc}"}
    def stream(self, messages: list[dict[str, str]]):
        try:
            with httpx.stream("POST", f"{self.endpoint}/api/chat", json={"model": self.model, "messages": messages, "stream": True, "options": self._options()}, timeout=self.timeout_seconds) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    if line:
                        payload = json.loads(line); token = payload.get("message", {}).get("content", "")
                        if token: yield token
        except (httpx.HTTPError, json.JSONDecodeError) as exc: raise LLMProviderError(f"Ollama stream failed: {exc}") from exc

# Hosted providers a user may bring their own key to. Base URLs are fixed here, never typed by a user, so a key (and the request that
# carries it) can only go to these HTTPS hosts and cannot be aimed at an internal address. Example models are suggestions the user can edit.
AI_PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1", "example_model": "gpt-4o-mini"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "example_model": "openai/gpt-4o-mini"},
    "groq": {"label": "Groq", "base_url": "https://api.groq.com/openai/v1", "example_model": "llama-3.3-70b-versatile"},
    "together": {"label": "Together AI", "base_url": "https://api.together.xyz/v1", "example_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo"},
    "mistral": {"label": "Mistral", "base_url": "https://api.mistral.ai/v1", "example_model": "mistral-small-latest"},
}


def _explain(exc: httpx.HTTPError) -> str:
    """A short, safe reason. Never the exception text, so nothing a provider echoes back can reach a user or a log."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return {401: "the provider rejected the API key", 403: "the key is not allowed to use this model", 404: "the provider does not know this model name", 429: "the provider's rate limit or quota was reached"}.get(code, f"the provider returned HTTP {code}")
    if isinstance(exc, httpx.TimeoutException): return "the provider timed out"
    return "the provider could not be reached"


class OpenAICompatibleLLMProvider(LLMProvider):
    """Hosted chat-completions API reached with a caller-supplied key (see AI_PROVIDER_PRESETS)."""
    def __init__(self, name: str, base_url: str, api_key: str, model: str, timeout_seconds: float):
        if not api_key or not model: raise LLMProviderError("An API key and a model name are required")
        self.name, self.model, self.timeout_seconds = name, model, timeout_seconds
        self._endpoint = base_url.rstrip("/") + "/chat/completions"
        self._headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> ToolTurn:
        wire = []
        for m in messages:
            if m["role"] == "assistant" and m.get("tool_calls"): wire.append({"role": "assistant", "content": m.get("content") or None, "tool_calls": [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": json.dumps(c["arguments"] or {})}} for c in m["tool_calls"]]})
            elif m["role"] == "tool": wire.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
            else: wire.append({"role": m["role"], "content": m["content"]})
        try:
            r = httpx.post(self._endpoint, json={"model": self.model, "messages": wire, "tools": [{"type": "function", "function": t} for t in tools]}, headers=self._headers, timeout=self.timeout_seconds)
            r.raise_for_status(); message = r.json()["choices"][0]["message"]
        except httpx.HTTPError as exc: raise LLMProviderError(f"{self.name} request failed: {_explain(exc)}") from None
        except (KeyError, IndexError, TypeError, ValueError): raise LLMProviderError(f"{self.name} returned an unexpected response") from None
        calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            try: arguments = json.loads(function.get("arguments") or "{}")
            except json.JSONDecodeError: arguments = None
            calls.append(ToolCall(id=str(call.get("id") or f"call_{len(calls)}"), name=str(function.get("name", "")), arguments=arguments if isinstance(arguments, dict) else None))
        return ToolTurn(content=(message.get("content") or "").strip(), calls=calls)
    def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            r = httpx.post(self._endpoint, json={"model": self.model, "messages": messages, "stream": False}, headers=self._headers, timeout=self.timeout_seconds)
            r.raise_for_status(); answer = (r.json()["choices"][0]["message"]["content"] or "").strip()
        except httpx.HTTPError as exc: raise LLMProviderError(f"{self.name} request failed: {_explain(exc)}") from None
        except (KeyError, IndexError, TypeError, ValueError): raise LLMProviderError(f"{self.name} returned an unexpected response") from None
        if not answer: raise LLMProviderError(f"{self.name} returned an empty response")
        return answer
    def stream(self, messages: list[dict[str, str]]):
        try:
            with httpx.stream("POST", self._endpoint, json={"model": self.model, "messages": messages, "stream": True}, headers=self._headers, timeout=self.timeout_seconds) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    if not line.startswith("data:"): continue
                    data = line[5:].strip()
                    if data == "[DONE]": break
                    choices = json.loads(data).get("choices") or []
                    token = (choices[0].get("delta") or {}).get("content") if choices else None
                    if token: yield token
        except httpx.HTTPError as exc: raise LLMProviderError(f"{self.name} request failed: {_explain(exc)}") from None
        except (json.JSONDecodeError, AttributeError, TypeError): raise LLMProviderError(f"{self.name} returned an unexpected response") from None


def get_llm_provider(settings: Settings) -> LLMProvider:
    host = urlparse(settings.ollama_url).hostname
    if settings.mode == DeploymentMode.LOCAL and host not in settings.model_host_allowlist: raise LLMProviderError("LOCAL mode permits only allow-listed model hosts (CYBERSHADOW_ALLOWED_MODEL_HOSTS; default is loopback)")
    if settings.llm_provider == "ollama": return OllamaLLMProvider(settings.ollama_url, settings.llm_model, settings.model_timeout_seconds, settings.llm_seed)
    raise LLMProviderError(f"Unsupported LLM provider: {settings.llm_provider}")
