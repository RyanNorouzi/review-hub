#!/usr/bin/env python3
"""
Pluggable model backends for the analysis stage. Stdlib only (urllib) -- no pip
install needed, so it runs in a bare WSL python3.

Supported backends (selected per-role in analysis_config.json):
  - "anthropic": Anthropic Messages API           (key env: ANTHROPIC_API_KEY)
  - "openai":    OpenAI chat-completions API       (key env: OPENAI_API_KEY)
  - "local":     any OpenAI-compatible endpoint    (Ollama / llama.cpp / vLLM;
                 key optional). Point base_url at your own server.
  - "manual":    no call -- raises ManualBackend so the caller emits a prompt
                 bundle for a human (or a later live run) to complete.

A backend that is not configured (missing key, unreachable endpoint, HTTP error)
raises BackendUnavailable with a reason; the caller records it and carries on with
whatever other backends succeed. Nothing here sends email or changes anything.
"""
import json, os, urllib.request, urllib.error


class BackendUnavailable(Exception):
    pass


class ManualBackend(Exception):
    pass


def _post(url, headers, payload, timeout):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:400]
        raise BackendUnavailable(f"HTTP {e.code}: {body}")
    except Exception as e:
        raise BackendUnavailable(f"{type(e).__name__}: {e}")


def call(cfg_all, spec, system, user, max_tokens=2000, timeout=120):
    """Call one model. Returns the response text, or raises BackendUnavailable /
    ManualBackend. `spec` is {"backend","model"}; cfg_all is the parsed config."""
    b = spec.get("backend")
    model = spec.get("model")
    if b == "manual":
        raise ManualBackend()
    bc = (cfg_all.get("backends") or {}).get(b)
    if not bc:
        raise BackendUnavailable(f"no backend config for '{b}'")
    key = os.environ.get(bc["api_key_env"]) if bc.get("api_key_env") else None

    if b == "anthropic":
        if not key:
            raise BackendUnavailable(f"{bc.get('api_key_env')} not set")
        url = bc["base_url"].rstrip("/") + "/v1/messages"
        headers = {
            "x-api-key": key,
            "anthropic-version": bc.get("anthropic_version", "2023-06-01"),
            "content-type": "application/json",
        }
        payload = {
            "model": model, "max_tokens": max_tokens, "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        j = _post(url, headers, payload, timeout)
        text = "".join(part.get("text", "") for part in j.get("content", []) if isinstance(part, dict))
        if not text.strip():
            raise BackendUnavailable(f"empty text (stop_reason={j.get('stop_reason')})")
        return text

    if b in ("openai", "local"):
        url = bc["base_url"].rstrip("/") + "/chat/completions"
        headers = {"content-type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        elif b == "openai":
            raise BackendUnavailable(f"{bc.get('api_key_env')} not set")
        payload = {
            "model": model, "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        j = _post(url, headers, payload, timeout)
        return j["choices"][0]["message"]["content"]

    raise BackendUnavailable(f"unknown backend '{b}'")


def available(cfg_all, spec):
    """Cheap check (no network) of whether a spec could plausibly run: config
    present and, for key-based backends, the key env set. Local is assumed
    reachable (we only find out for sure on the call)."""
    b = spec.get("backend")
    if b == "manual":
        return False
    bc = (cfg_all.get("backends") or {}).get(b)
    if not bc:
        return False
    if b in ("anthropic", "openai"):
        return bool(os.environ.get(bc.get("api_key_env", "")))
    return True  # local
