import json
import asyncio
import logging
import litellm

# Silence LiteLLM's noisy stderr banners ("Provider List: ...",
# "Give Feedback / Get Help: ...", "LiteLLM.Info: ...") — they print even on
# SUCCESSFUL calls and are not errors. This keeps scan output clean.
try:
    litellm.suppress_debug_info = True
except Exception:
    pass
try:
    litellm.set_verbose = False
except Exception:
    pass
logging.getLogger("LiteLLM").setLevel(logging.ERROR)


class LLMProvider:
    """Provider-agnostic LLM wrapper using LiteLLM."""

    def __init__(
        self,
        model: str = "gemini/gemini-2.0-flash",
        api_key: str = "",
        api_base: str = "",
        reasoning_effort: str = "high"
    ):
        self.model = model
        self.api_key = api_key
        self.api_base = api_base
        self.reasoning_effort = reasoning_effort

        # Per-request LLM timeout (seconds) so a stalled completion can't hang
        # the whole scan — falls through to the retry/backoff loop instead.
        import os as _os
        try:
            self.request_timeout = float(_os.environ.get("CYBRIENT_LLM_TIMEOUT", "90"))
        except (TypeError, ValueError):
            self.request_timeout = 90.0

        # Fallback model chain — used when the primary model is rate-limited,
        # hits its daily quota, or the upstream is overloaded. Configure with
        # CYBRIENT_LLM_FALLBACKS (comma-separated model ids). For OpenRouter
        # primaries we default to a couple of free models on *different*
        # upstreams, which dodges single-provider overloads. (All :free models
        # share OpenRouter's account-wide daily cap, so these help with
        # transient errors — not an exhausted daily quota; for that, add a local
        # model such as 'ollama/llama3.2' to the fallback list.)
        fb_env = _os.environ.get("CYBRIENT_LLM_FALLBACKS", "").strip()
        if fb_env:
            self.fallback_models = [m.strip() for m in fb_env.split(",") if m.strip()]
        elif model.lower().startswith("openrouter/"):
            self.fallback_models = [
                "openrouter/google/gemma-2-9b-it:free",
                "openrouter/meta-llama/llama-3.3-70b-instruct:free",
            ]
        else:
            self.fallback_models = []

        # Circuit breaker: set once a non-recoverable daily quota is hit, so the
        # rest of the run skips the LLM entirely instead of re-failing each step.
        self.hard_limited = False

        # Models that failed with a permanent error (404/not-found, unknown
        # model id). These never recover during a run, so we remember them and
        # skip them on every subsequent step instead of burning 3 retries each.
        self.dead_models = set()

        # Token usage tracking
        self.input_tokens = 0
        self.output_tokens = 0
        self.total_cost = 0.0

        import os

        # Auto-detect Ollama and set api_base
        self._is_ollama = "ollama" in model.lower()

        if self._is_ollama:
            # Ollama doesn't need an API key
            if not self.api_base:
                self.api_base = os.environ.get(
                    "OLLAMA_API_BASE",
                    "http://localhost:11434",
                )
            if not self.api_key:
                self.api_key = "ollama-local"
            litellm.api_base = self.api_base
            os.environ.setdefault("OPENAI_API_KEY", "ollama-local")
        else:
            # Configure litellm for cloud providers
            if api_key:
                litellm.api_key = api_key
                if "gemini" in model.lower():
                    os.environ["GEMINI_API_KEY"] = api_key
                elif "openai" in model.lower() or "gpt" in model.lower():
                    os.environ["OPENAI_API_KEY"] = api_key
                elif "xai" in model.lower() or "grok" in model.lower():
                    os.environ["XAI_API_KEY"] = api_key
                elif "anthropic" in model.lower() or "claude" in model.lower():
                    os.environ["ANTHROPIC_API_KEY"] = api_key
                elif "groq" in model.lower():
                    os.environ["GROQ_API_KEY"] = api_key
                elif "openrouter" in model.lower():
                    os.environ["OPENROUTER_API_KEY"] = api_key

            # OpenRouter: read key from env if not provided, set api_base
            if "openrouter" in model.lower():
                if not self.api_key:
                    self.api_key = os.environ.get("OPENROUTER_API_KEY", "")
                if self.api_key:
                    os.environ["OPENROUTER_API_KEY"] = self.api_key
                if not api_base:
                    litellm.api_base = "https://openrouter.ai/api/v1"

            if api_base:
                litellm.api_base = api_base

        litellm.drop_params = True

        # ---- Provider capability discovery (see llm/adapters.py) ----
        # Capabilities are provider-level, overridable via env, and used to
        # decide whether to send tool schemas and how to cap output tokens.
        self._cap_overrides = {}
        try:
            _cl = os.environ.get("CYBRIENT_CTX_LIMIT")
            if _cl:
                self._cap_overrides["context_limit"] = int(_cl)
        except (TypeError, ValueError):
            pass
        _st = os.environ.get("CYBRIENT_SUPPORTS_TOOLS")
        if _st not in (None, ""):
            self._cap_overrides["supports_tools"] = str(_st).lower() in (
                "1", "true", "yes", "on")
        try:
            from llm.adapters import capabilities_for
            self.capabilities = capabilities_for(model, self.api_base, self._cap_overrides)
        except Exception:
            self.capabilities = None
        self._tools_unsupported_warned = False

    def capability_summary(self) -> str:
        return self.capabilities.redacted() if self.capabilities else f"{self.model} (caps unknown)"

    # =========================================================
    # CHAT
    # =========================================================

    async def chat(
        self,
        messages: list,
        tools: list = None,
        tool_choice: str = "auto"
    ) -> dict:
        """Send a chat completion request.

        Returns:
            dict with 'type' key:
            - {"type": "tool_call", "tool": name, "arguments": args}
            - {"type": "text", "content": text}
        """

        # Circuit breaker: a daily free-tier cap won't clear during this run, so
        # once tripped we fail fast (no network, no retries, no error wall).
        if self.hard_limited:
            raise RuntimeError(
                "LLM disabled for this run (daily free-tier limit already reached)"
            )

        # Build the model chain: primary first, then configured fallbacks.
        # Drop any model already known-dead (404/unknown-id) this run.
        model_chain = []
        for _m in [self.model, *self.fallback_models]:
            if _m and _m not in model_chain and _m not in self.dead_models:
                model_chain.append(_m)
        if not model_chain:
            # Every model got marked dead — nothing left to try this run.
            self.hard_limited = True
            raise RuntimeError(
                "LLM disabled for this run (all configured models returned a "
                "permanent error, e.g. 404/unknown model id)"
            )

        per_model_retries = 3
        base_delay = 1.0  # Exponential backoff base
        last_exc = None
        free_tier_exhausted = False
        auth_failed = False

        async def _call(current_model):
            _model_is_ollama = "ollama" in current_model.lower()

            # Adapt the request to THIS model's provider capabilities (the
            # fallback chain may mix providers with different capabilities).
            from llm.adapters import capabilities_for, RequestAdapter
            caps = capabilities_for(current_model, self.api_base, self._cap_overrides)
            adapter = RequestAdapter(caps)
            req_tokens = 2048 if _model_is_ollama else 4096
            ap = adapter.params(want_tools=bool(tools), requested_max_tokens=req_tokens)

            kwargs = {
                "model": current_model,
                "messages": messages,
                "temperature": 0.1,
                "max_tokens": ap["max_tokens"],
                "timeout": self.request_timeout,
            }
            # Only send api_base for Ollama models — cloud fallbacks
            # (Groq, OpenRouter, etc.) resolve their own endpoints.
            if _model_is_ollama and self.api_base:
                kwargs["api_base"] = self.api_base
            if self.api_key and _model_is_ollama:
                kwargs["api_key"] = self.api_key
            if tools and ap["send_tools"]:
                kwargs["tools"] = tools
                kwargs["tool_choice"] = tool_choice
            elif ap["tools_dropped"] and not self._tools_unsupported_warned:
                print(f"[*] Provider '{caps.provider}' for model '{current_model}' "
                      f"has no tool-calling support — using text-mode planning.")
                self._tools_unsupported_warned = True


            response = await litellm.acompletion(**kwargs)

            # Track usage
            usage = getattr(response, "usage", None)
            if usage:
                self.input_tokens += getattr(usage, "prompt_tokens", 0)
                self.output_tokens += getattr(usage, "completion_tokens", 0)

            # Track cost via litellm
            try:
                cost = litellm.completion_cost(completion_response=response)
                if cost:
                    self.total_cost += cost
            except Exception:
                pass

            # Parse response
            choice = response.choices[0]
            message = choice.message
            tool_calls = getattr(message, "tool_calls", None)

            if tool_calls and len(tool_calls) > 0:
                tc = tool_calls[0]
                fn = tc.function
                try:
                    arguments = json.loads(fn.arguments)
                except (json.JSONDecodeError, TypeError):
                    arguments = {}
                result = {
                    "type": "tool_call",
                    "tool": fn.name,
                    "arguments": arguments,
                }
                if len(tool_calls) > 1:
                    result["parallel_calls"] = []
                    for extra_tc in tool_calls[1:]:
                        extra_fn = extra_tc.function
                        try:
                            extra_args = json.loads(extra_fn.arguments)
                        except (json.JSONDecodeError, TypeError):
                            extra_args = {}
                        result["parallel_calls"].append({
                            "tool": extra_fn.name,
                            "arguments": extra_args,
                        })
                return result

            content = getattr(message, "content", "") or ""
            return {"type": "text", "content": content}

        for _m_idx, current_model in enumerate(model_chain):
            # Once the shared daily free-tier cap is hit, every other :free
            # model fails the same way — skip straight to a non-free one.
            if free_tier_exhausted and str(current_model).endswith(":free"):
                print(f"[*] Skipping {current_model} — daily free-tier limit already hit.")
                continue
            if _m_idx > 0:
                print(f"[*] Falling back to model: {current_model}")

            for attempt in range(per_model_retries):
                try:
                    result = await _call(current_model)
                    if current_model != self.model:
                        print(f"[*] '{current_model}' worked — using it for the rest of this run.")
                        self.model = current_model  # stick to the working model
                    return result

                except Exception as exc:
                    last_exc = exc
                    exc_str = str(exc).lower()
                    is_daily = (
                        "per-day" in exc_str or "free-models-per-day" in exc_str
                        or "per_day" in exc_str or "daily" in exc_str
                    )
                    is_rate = (
                        "rate_limit" in exc_str or "ratelimit" in exc_str
                        or "rate limit" in exc_str or "429" in exc_str
                    )
                    is_unavail = (
                        "overloaded" in exc_str or "503" in exc_str
                        or "serviceunavailable" in exc_str or "service unavailable" in exc_str
                    )
                    is_auth = (
                        "authenticationerror" in exc_str or "api key expired" in exc_str
                        or "invalid_token" in exc_str or "invalid api key" in exc_str
                        or "no auth credentials" in exc_str or "unauthorized" in exc_str
                        or "401" in exc_str
                    )
                    is_connection = (
                        "connection" in exc_str or "timed out" in exc_str
                        or "timeout" in exc_str or "refused" in exc_str
                        or "apiconnectionerror" in exc_str
                        or "ollamaexception" in exc_str
                    )
                    # Unknown / nonexistent model id: the upstream returns 404
                    # "page not found". Retrying — or re-trying next step — can
                    # never succeed, so we mark the model dead for the whole run.
                    is_not_found = (
                        "notfounderror" in exc_str or "404" in exc_str
                        or "page not found" in exc_str or "model_not_found" in exc_str
                        or "does not exist" in exc_str or "no such model" in exc_str
                    )
                    # Prompt itself exceeds the per-request / per-minute token
                    # limit ("Request too large", context-length). The identical
                    # payload will fail again, so don't sleep-and-retry it.
                    is_too_large = (
                        "request too large" in exc_str
                        or "reduce your message size" in exc_str
                        or "context_length_exceeded" in exc_str
                        or "maximum context length" in exc_str
                        or "too many tokens" in exc_str
                    )
                    print(
                        f"[!] LLM error on {current_model} "
                        f"(attempt {attempt + 1}/{per_model_retries}): {exc}"
                    )

                    # Permanent model error (bad/unknown id). Remember it so the
                    # rest of the run skips it entirely, and move on now.
                    if is_not_found:
                        self.dead_models.add(current_model)
                        print(
                            f"[!] {current_model} returned 404/unknown-model — "
                            f"marking it dead and skipping it for the rest of this run."
                        )
                        break

                    # Payload too big for this model — retrying the same prompt
                    # is hopeless. Fall through to the next model immediately.
                    if is_too_large:
                        print(
                            f"[!] Request too large for {current_model} — "
                            f"skipping retries, falling back to next model."
                        )
                        break

                    # Expired / invalid API key: retrying the same key is useless.
                    # Stop retrying this model and move on; if the whole chain is
                    # auth-broken we trip the breaker below.
                    if is_auth:
                        auth_failed = True
                        print(
                            f"[!] Auth failed on {current_model} (expired/invalid key) — "
                            f"not retrying this model."
                        )
                        break

                    # Daily quota is hopeless on this (and every other free)
                    # model — don't burn retries; move to the next model now.
                    if is_daily:
                        free_tier_exhausted = True
                        print(
                            f"[!] Daily free-tier limit reached on {current_model} — "
                            f"switching model instead of waiting."
                        )
                        break

                    # Connection error (Ollama down, timeout, refused) — no
                    # point retrying the same unreachable endpoint.  Fall
                    # through to the next model in the chain immediately.
                    if is_connection and len(model_chain) > 1:
                        print(
                            f"[!] Connection failed on {current_model} — "
                            f"skipping retries, falling back to next model."
                        )
                        break

                    if attempt < per_model_retries - 1:
                        if is_rate:
                            wait_time = 8.0
                        elif is_unavail:
                            wait_time = max(base_delay * (2 ** attempt), 4.0)
                        else:
                            wait_time = base_delay * (2 ** attempt)
                        print(f"[*] Retrying {current_model} in {wait_time:.1f}s...")
                        await asyncio.sleep(wait_time)
                    # else: this model's retries are exhausted → next model

        # Entire chain failed.
        if free_tier_exhausted:
            # Trip the breaker so subsequent calls this run skip the LLM entirely.
            self.hard_limited = True
            print(
                "[!] OpenRouter daily free-tier limit (50/day) is exhausted across all free models.\n"
                "    Disabling the LLM for the rest of this run (deterministic planner takes over).\n"
                "    Fixes: wait for the daily reset, add OpenRouter credits, or set CYBRIENT_LLM_FALLBACKS\n"
                "    to a local model (e.g. 'ollama/llama3.2' — run 'ollama serve' first)."
            )
        elif auth_failed:
            # Expired/invalid key won't fix itself mid-run — stop calling the LLM.
            self.hard_limited = True
            print(
                "[!] LLM API key is expired/invalid (HTTP 401) across all configured models.\n"
                "    Disabling the LLM for the rest of this run — the DETERMINISTIC planner takes\n"
                "    over, so the scan still runs every tool (just without LLM-guided planning).\n"
                "    Fixes: set a valid key via --api-key / the provider's API-key env var, or point\n"
                "    CYBRIENT_LLM_FALLBACKS at a local model (e.g. 'ollama/llama3.2' + 'ollama serve')."
            )
        print("[!] All models (primary + fallbacks) failed.")
        if last_exc:
            raise last_exc
        return {"type": "text", "content": "LLM request failed"}

    # =========================================================
    # TOOL SCHEMA GENERATION
    # =========================================================

    def generate_tool_schemas(
        self,
        registry
    ) -> list:
        """Generate OpenAI function calling schemas
        from a ToolRegistry."""

        descriptions = {
            "crawl": (
                "Crawl a web application to discover "
                "pages, endpoints, parameters, "
                "JavaScript files, and API routes."
            ),
            "browser": (
                "Use a headless browser to load a page, "
                "capture network requests, discover API "
                "calls, and collect JavaScript sources."
            ),
            "analyze": (
                "Analyze a web page for URLs, API "
                "endpoints, and interesting security "
                "patterns."
            ),
            "http_request": (
                "Send an HTTP GET request to inspect "
                "an endpoint's response headers, "
                "status code, and body."
            ),
            "validate": (
                "Validate and summarize security "
                "observations collected so far."
            ),
            "xss": (
                "Test a URL parameter for Cross-Site "
                "Scripting by injecting canary values "
                "and checking for reflection."
            ),
            "sqli": (
                "Test a URL parameter for SQL Injection "
                "using error-based, time-based, "
                "boolean-based, and UNION techniques."
            ),
            "ssrf": (
                "Test a URL parameter for Server-Side "
                "Request Forgery by injecting internal "
                "IP addresses and cloud metadata URLs."
            ),
            "csrf": (
                "Check a page for Cross-Site Request "
                "Forgery protection by analyzing forms, "
                "tokens, and cookie attributes."
            ),
            "idor": (
                "Test a URL parameter for Insecure "
                "Direct Object References by trying "
                "different ID values."
            ),
            "cmdi": (
                "Test a URL parameter for OS Command "
                "Injection using time-based and "
                "canary-based detection."
            ),
            "ssti": (
                "Test a URL parameter for Server-Side "
                "Template Injection using math "
                "expression canaries."
            ),
            "headers": (
                "Analyze HTTP response security "
                "headers, cookies, CORS configuration, "
                "and server version disclosure."
            ),
            "auth": (
                "Analyze authentication endpoints for "
                "rate limiting, username enumeration, "
                "and JWT security issues."
            ),
            "nuclei": (
                "Run Nuclei vulnerability scanner "
                "templates against a target URL."
            ),
            "blind_sqli": (
                "Test a URL parameter for Blind SQL "
                "Injection using boolean-based and "
                "time-based comparison techniques."
            ),
            "nosqli": (
                "Test a URL parameter for NoSQL "
                "Injection using MongoDB operator "
                "injection ($ne, $gt, $regex)."
            ),
            "lfi": (
                "Test a URL parameter for Local File "
                "Inclusion using path traversal "
                "payloads and PHP wrappers."
            ),
            "http_smuggling": (
                "Test a URL for HTTP Request Smuggling "
                "using CL.TE and TE.CL header "
                "ambiguity techniques."
            ),
            "ffuf": (
                "Content discovery: brute-force hidden endpoints, "
                "directories, and files under the target using the "
                "ffuf fuzzer. Run after crawling to find routes with "
                "no inbound links. Discovered endpoints feed later tests."
            ),
        }

        parameter_schemas = {
            "crawl": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to crawl"
                    }
                },
                "required": ["url"]
            },
            "browser": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to browse"
                    }
                },
                "required": ["url"]
            },
            "analyze": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to analyze"
                    }
                },
                "required": ["url"]
            },
            "http_request": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to request"
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET"],
                        "description": "HTTP method"
                    }
                },
                "required": ["url"]
            },
            "validate": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": [
                            "summarize",
                            "classify_severity"
                        ],
                        "description": "Validation mode"
                    }
                },
                "required": []
            },
            "xss": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with query parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "sqli": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with query parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "ssrf": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with parameter "
                            "accepting a URL value"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "csrf": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL of page with forms"
                        )
                    }
                },
                "required": ["url"]
            },
            "idor": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with ID parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Parameter containing "
                            "the object ID"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "cmdi": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with parameter "
                            "passed to a shell"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "ssti": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with parameter "
                            "rendered in a template"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "headers": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL to check headers"
                        )
                    }
                },
                "required": ["url"]
            },
            "auth": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL of login/auth endpoint"
                        )
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["analyze", "jwt"],
                        "description": (
                            "Analysis mode"
                        )
                    }
                },
                "required": ["url"]
            },
            "blind_sqli": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with query parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "nosqli": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with query parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "lfi": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL with file/path parameter"
                        )
                    },
                    "parameter": {
                        "type": "string",
                        "description": (
                            "Query parameter to test"
                        )
                    }
                },
                "required": ["url", "parameter"]
            },
            "http_smuggling": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "URL to test for smuggling"
                        )
                    }
                },
                "required": ["url"]
            },
            "nuclei": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "Target URL to scan"
                        )
                    }
                },
                "required": ["url"]
            },
            "ffuf": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": (
                            "Base URL to fuzz; /FUZZ is appended"
                        )
                    }
                },
                "required": ["url"]
            },
        }

        schemas = []

        for tool_name in registry.list_tools():

            inst = registry.get(tool_name)
            # MCP-bridged tools carry their own description + JSON input schema.
            if getattr(inst, "is_mcp", False):
                desc = getattr(inst, "description", None) or f"MCP tool {tool_name}"
                params = getattr(inst, "input_schema", None) or {
                    "type": "object", "properties": {}
                }
            else:
                desc = descriptions.get(
                    tool_name,
                    f"Run the {tool_name} tool"
                )

                params = parameter_schemas.get(
                    tool_name,
                    {
                        "type": "object",
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "Target URL"
                            }
                        },
                        "required": ["url"]
                    }
                )

            schemas.append({
                "type": "function",
                "function": {
                    "name": tool_name,
                    "description": desc,
                    "parameters": params
                }
            })

        # Add the special "finish" tool
        schemas.append({
            "type": "function",
            "function": {
                "name": "finish",
                "description": (
                    "End the scan. Call when all "
                    "relevant tests have been "
                    "completed."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "reason": {
                            "type": "string",
                            "description": (
                                "Why scanning is done"
                            )
                        }
                    },
                    "required": ["reason"]
                }
            }
        })

        return schemas
