import openai
import json
import asyncio
import copy
import time
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from openai import OpenAI, AsyncOpenAI
from typing import List, Dict, Any, Optional

from auto_firm_agent.agent_core.llm.callbacks import DefaultCallback
from auto_firm_agent.agent_core.llm.config import (
    infer_mode_from_messages,
    resolve_llm_client_config,
    resolve_provider_config,
    resolve_request_provider,
)
from auto_firm_agent.agent_core.llm.logging import (
    log_token_usage_if_enabled,
    notify_llm_end,
    notify_llm_new_token,
    notify_llm_start,
)
from auto_firm_agent.agent_core.request_cache import JsonCache, canonical_json, digest
from auto_firm_agent.agent_core.llm.response import (
    ZERO_USAGE,
    build_chat_completion_result,
    build_chat_request_kwargs,
    build_stream_completion_result,
)


class LLMTransportError(RuntimeError):
    def __init__(self, message: str, *, error_type: str, error_detail: str = "") -> None:
        super().__init__(message)
        self.error_type = error_type
        self.error_detail = error_detail


class LLMBudgetExceeded(LLMTransportError):
    def __init__(self, message: str, *, error_detail: str = "") -> None:
        super().__init__(message, error_type="LLMBudgetExceeded", error_detail=error_detail)


@lru_cache(maxsize=16)
def _cached_price_table(path: str) -> dict[str, Any]:
    from auto_firm_agent.benchmark.pricing import load_price_table

    return load_price_table(Path(path))


_BUDGET_KEY = {"kind": "experiment_budget"}


def _maximum_price_rates(price: Any) -> tuple[float, float, float]:
    rows = [price, *getattr(price, "utc_time_bands", ())]
    input_rates = [float(row.input_per_million_usd) for row in rows]
    output_rates = [float(row.output_per_million_usd) for row in rows]
    cached_rates = [
        float(row.cached_input_per_million_usd)
        for row in rows
        if row.cached_input_per_million_usd is not None
    ]
    return max(input_rates), max(output_rates), max(cached_rates or [0.0])


def _budget_state(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {"spent_usd": 0.0, "reservations": {}}
    reservations = value.get("reservations")
    state = {
        "spent_usd": float(value.get("spent_usd", 0) or 0),
        "reservations": dict(reservations) if isinstance(reservations, dict) else {},
    }
    if value.get("cap_usd") is not None:
        state["cap_usd"] = float(value["cap_usd"])
    return state


class LLMClient:
    def __init__(self, config_path: str = 'config.ini', llm_overrides: Optional[Dict[str, Any]] = None):
        override_key = json.dumps(llm_overrides or {}, sort_keys=True, default=str)
        if not hasattr(self, 'initialized') or getattr(self, '_override_key', None) != override_key:
            self.llm_overrides = llm_overrides or {}
            self.config, self.active_text_provider, self.active_vision_provider = resolve_llm_client_config(
                config_path,
                self.llm_overrides,
                start_file=__file__,
            )

            self._provider_cache: Dict[str, Dict[str, Any]] = {}

        self.callbacks = []
        self.initialized = True
        self._override_key = override_key
        self._cache_namespace = str(llm_overrides.get("token_run_id") or uuid4().hex) if llm_overrides else uuid4().hex
    
    def add_callback(self, callback):
        if callback not in self.callbacks:
            self.callbacks.append(callback)
    
    def remove_callback(self, callback):
        if callback in self.callbacks:
            self.callbacks.remove(callback)

    def _load_provider(self, provider_name: str) -> Dict[str, Any]:
        if provider_name in self._provider_cache:
            return self._provider_cache[provider_name]
        provider_config = resolve_provider_config(
            self.config,
            provider_name,
            self.llm_overrides,
        )
        api_key = provider_config['api_key']
        base_url = provider_config['base_url']
        org_id = provider_config['org_id']
        
        client = OpenAI(
            api_key=api_key,
            base_url=base_url if base_url else None,
            organization=org_id if org_id else None
        )
        
        async_client = AsyncOpenAI(
            api_key=api_key,
            base_url=base_url if base_url else None,
            organization=org_id if org_id else None
        )

        cfg = dict(provider_config)
        cfg.update({
            'client': client,
            'async_client': async_client,
        })
        self._provider_cache[provider_name] = cfg
        return cfg

    def _infer_mode_from_messages(self, messages: List[Dict[str, Any]]) -> str:
        return infer_mode_from_messages(messages)

    def _token_usage_target(self, output_dir: Optional[str]) -> tuple[str | Path | None, str]:
        configured_path = self.llm_overrides.get("token_usage_path")
        path = configured_path or (Path(output_dir) / "token_usage.jsonl" if output_dir else None)
        return path, str(self.llm_overrides.get("token_run_id", ""))

    def _log_llm_call(
        self,
        *,
        output_dir: Optional[str],
        call_id: str,
        provider: str,
        model: str,
        seed: int,
        stream: bool,
        messages: List[Dict[str, Any]],
        started_at: float,
        attempts: int,
        status: str,
        usage: Optional[Dict[str, Any]] = None,
        content: str = "",
        error_type: str = "",
        error_detail: str = "",
        event: str = "llm_call",
        request_hash: str = "",
        source_total_tokens: int | None = None,
    ) -> None:
        token_usage_path, run_id = self._token_usage_target(output_dir)
        record: Dict[str, Any] = {**ZERO_USAGE, **dict(usage or {})}
        record.update({
            "event": event,
            "call_id": call_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "provider": provider,
            "model": model,
            "seed": seed,
            "stream": stream,
            "status": status,
            "attempts": attempts,
            "retries": max(0, attempts - 1),
            "latency_seconds": round(time.perf_counter() - started_at, 6),
            "prompt_bytes": len(json.dumps(messages, ensure_ascii=False, default=str).encode("utf-8")),
            "completion_bytes": len(str(content or "").encode("utf-8")),
        })
        if error_type:
            record["error_type"] = error_type
        if error_detail:
            record["error_detail"] = error_detail[:1000]
        if request_hash:
            record["request_hash"] = request_hash
        if source_total_tokens is not None:
            record["source_total_tokens"] = source_total_tokens
        log_token_usage_if_enabled(token_usage_path, record, run_id)

    def _request_cache(self, output_dir: Optional[str]) -> JsonCache | None:
        path = self._cache_path(output_dir)
        if path is None:
            return None
        configured_dir = self.llm_overrides.get("request_cache_dir")
        namespace = "llm:shared" if configured_dir else f"llm:{self._cache_namespace}"
        return JsonCache(path, namespace=namespace)

    def _circuit_cache(self, output_dir: Optional[str]) -> JsonCache:
        path = self._cache_path(output_dir)
        return JsonCache(path, namespace="llm:circuit")

    def _cache_path(self, output_dir: Optional[str]) -> Path | None:
        if self.llm_overrides.get("request_cache_enabled") is False:
            return None
        configured_dir = self.llm_overrides.get("request_cache_dir")
        token_usage_path = self.llm_overrides.get("token_usage_path")
        if configured_dir:
            return Path(configured_dir) / "llm_request_cache.sqlite"
        elif token_usage_path:
            return Path(token_usage_path).parent / "llm_request_cache.sqlite"
        elif output_dir:
            return Path(output_dir) / "llm_request_cache.sqlite"
        return None

    def _request_cache_key(
        self,
        *,
        provider: str,
        model: str,
        temperature: Any,
        seed: int,
        stream: bool,
        mode: Optional[str],
        messages: List[Dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "provider": provider,
            "model": model,
            "temperature": temperature,
            "seed": seed,
            "stream": stream,
            "mode": mode,
            "messages": messages,
            "request_options": self._cache_request_options(),
        }

    def _request_options(self) -> dict[str, Any]:
        return {
            "reasoning_enabled": self.llm_overrides.get("reasoning_enabled"),
            "structured_output_enabled": bool(
                self.llm_overrides.get("structured_output_enabled", False)
            ),
        }

    def _cache_request_options(self) -> dict[str, Any]:
        options = self._request_options()
        cached_options = dict(options)
        if cached_options["reasoning_enabled"] is None:
            del cached_options["reasoning_enabled"]
        if cached_options["structured_output_enabled"] is False:
            del cached_options["structured_output_enabled"]
        return cached_options

    def _request_hash(self, key: dict[str, Any]) -> str:
        return digest("llm_request", key)

    def _circuit_error(self, cache: JsonCache) -> LLMTransportError | None:
        state = cache.get({"kind": "circuit_breaker"})
        if not isinstance(state, dict) or state.get("state") != "open":
            return None
        if state.get("permanent") is True:
            return LLMTransportError(
                "LLM circuit is permanently open; reset it after resolving the provider failure: "
                f"{state.get('reason', '')}",
                error_type="LLMCircuitOpen",
                error_detail=str(state.get("reason", "")),
            )
        try:
            open_until = float(state.get("open_until", 0) or 0)
        except (TypeError, ValueError):
            return None
        if time.time() >= open_until:
            return None
        return LLMTransportError(
            f"LLM circuit is open until {open_until}: {state.get('reason', '')}",
            error_type="LLMCircuitOpen",
            error_detail=str(state.get("reason", "")),
        )

    def _trip_circuit(self, cache: JsonCache, error: LLMTransportError) -> None:
        permanent = self._is_permanent_circuit_error(error)
        cooldown_seconds = int(self.llm_overrides.get("circuit_breaker_cooldown_seconds", 900) or 900)
        cache.set({"kind": "circuit_breaker"}, {
            "state": "open",
            "opened_at": time.time(),
            "open_until": None if permanent else time.time() + max(1, cooldown_seconds),
            "permanent": permanent,
            "error_type": error.error_type,
            "reason": error.error_detail or str(error),
        })

    def _clear_circuit(self, cache: JsonCache) -> None:
        cache.set({"kind": "circuit_breaker"}, {"state": "closed", "opened_at": None, "open_until": 0})

    def _is_permanent_circuit_error(self, error: LLMTransportError) -> bool:
        detail = f"{error.error_detail} {error}".lower()
        return "insufficient balance" in detail or "error code: 402" in detail

    def _reserve_budget(self, cache: JsonCache, messages: List[Dict[str, Any]]) -> dict[str, Any]:
        cap = float(self.llm_overrides.get("budget_usd") or 0)
        if cap <= 0:
            raise LLMBudgetExceeded("LLM budget_usd must be positive")
        price_path = str(self.llm_overrides.get("budget_price_table") or "")
        if not price_path:
            raise LLMBudgetExceeded("LLM budget_price_table is required when budget_usd is set")
        prices = _cached_price_table(price_path)
        price = prices.get(str(self.llm_overrides.get("model") or ""))
        if price is None:
            raise LLMBudgetExceeded(f"LLM budget price table has no model {self.llm_overrides.get('model')!r}")

        prompt_estimate = max(1, len(canonical_json(messages)))
        input_rate, output_rate, _ = _maximum_price_rates(price)
        prompt_cost = prompt_estimate * input_rate / 1_000_000
        reservation_ttl = max(1, int(self.llm_overrides.get("budget_reservation_ttl_seconds", 900) or 900))
        reservation_id = uuid4().hex
        now = time.time()
        with cache.locked(_BUDGET_KEY):
            state = _budget_state(cache.get(_BUDGET_KEY))
            state_cap = state.get("cap_usd")
            if state_cap is None:
                state["cap_usd"] = cap
            elif abs(float(state_cap) - cap) > 1e-9:
                raise LLMBudgetExceeded(
                    f"LLM budget cap mismatch: cache=${float(state_cap):.6f}, config=${cap:.6f}"
                )
            state["reservations"] = {
                reservation_id: reservation
                for reservation_id, reservation in state["reservations"].items()
                if float(reservation.get("expires_at", 0) or 0) > now
            }
            reserved = sum(float(row.get("amount", 0) or 0) for row in state["reservations"].values())
            remaining = cap - float(state.get("spent_usd", 0) or 0) - reserved
            if remaining <= 0 or prompt_cost >= remaining:
                raise LLMBudgetExceeded(
                    f"LLM budget exceeded: cap=${cap:.6f}, spent=${state.get('spent_usd', 0):.6f}, "
                    f"reserved=${reserved:.6f}"
                )
            output_capacity = configured_output_capacity = int(
                self.llm_overrides.get("budget_max_output_tokens", 8192) or 8192
            )
            if output_rate > 0:
                output_capacity = int((remaining - prompt_cost) * 1_000_000 / output_rate)
            max_output_tokens = min(configured_output_capacity, output_capacity)
            if max_output_tokens < 1:
                raise LLMBudgetExceeded(
                    f"LLM budget has insufficient output headroom: remaining=${remaining:.6f}"
                )
            amount = prompt_cost + max_output_tokens * output_rate / 1_000_000
            if amount > remaining:
                raise LLMBudgetExceeded(
                    f"LLM request reservation ${amount:.6f} exceeds remaining budget ${remaining:.6f}"
                )
            state["reservations"][reservation_id] = {
                "amount": amount,
                "expires_at": now + reservation_ttl,
                "prompt_estimate": prompt_estimate,
                "max_output_tokens": max_output_tokens,
            }
            cache.set(_BUDGET_KEY, state)
        return {
            "reservation_id": reservation_id,
            "amount": amount,
            "max_output_tokens": max_output_tokens,
            "prompt_estimate": prompt_estimate,
        }

    def _settle_budget(
        self,
        cache: JsonCache,
        reservation: dict[str, Any],
        *,
        usage: dict[str, Any],
        completion_text: str = "",
    ) -> None:
        prompt = int(usage.get("prompt_tokens") or 0)
        completion = int(usage.get("completion_tokens") or 0)
        if prompt == 0 and completion == 0:
            prompt = int(reservation.get("prompt_estimate") or 0)
            completion = len(completion_text)
        cost = self._budget_cost(
            prompt_tokens=prompt,
            completion_tokens=completion,
            cached_tokens=int(usage.get("cached_tokens") or 0),
        )
        with cache.locked(_BUDGET_KEY):
            state = _budget_state(cache.get(_BUDGET_KEY))
            state["reservations"].pop(str(reservation.get("reservation_id")), None)
            state["spent_usd"] = float(state.get("spent_usd", 0) or 0) + cost
            cache.set(_BUDGET_KEY, state)

    def _release_budget(self, cache: JsonCache, reservation: dict[str, Any]) -> None:
        with cache.locked(_BUDGET_KEY):
            state = _budget_state(cache.get(_BUDGET_KEY))
            state["reservations"].pop(str(reservation.get("reservation_id")), None)
            cache.set(_BUDGET_KEY, state)

    def _budget_cost(self, *, prompt_tokens: int, completion_tokens: int, cached_tokens: int) -> float:
        price_path = str(self.llm_overrides.get("budget_price_table") or "")
        prices = _cached_price_table(price_path)
        price = prices.get(str(self.llm_overrides.get("model") or ""))
        input_rate, output_rate, cached_rate = _maximum_price_rates(price) if price is not None else (0, 0, 0)
        cached = min(cached_tokens, prompt_tokens)
        return (
            (prompt_tokens - cached) * input_rate / 1_000_000
            + completion_tokens * output_rate / 1_000_000
            + cached * (cached_rate or 0) / 1_000_000
        )

    def invoke(self, messages: List[Dict[str, Any]], stream: bool = False,
                timeout: Optional[float] = None, max_retries: int = 3, output_dir: Optional[str] = None,
                mode: Optional[str] = None) -> Dict[str, Any]:
        cache = self._request_cache(output_dir)
        circuit_cache = self._circuit_cache(output_dir)
        budget_reservation = None
        _, provider_name = resolve_request_provider(
            messages,
            mode,
            self.active_text_provider,
            self.active_vision_provider,
        )
        cfg = self._load_provider(provider_name)
        budget_enabled = bool(self.llm_overrides.get("budget_usd"))
        if budget_enabled and (cache is None or circuit_cache.path is None):
            raise LLMBudgetExceeded("LLM budget requires a persistent request cache")
        key = self._request_cache_key(
            provider=provider_name,
            model=cfg["model"],
            temperature=cfg["temperature"],
            seed=int(self.llm_overrides.get("seed", 42)),
            stream=stream,
            mode=mode,
            messages=messages,
        )
        if cache is None:
            circuit_error = self._circuit_error(circuit_cache)
            if circuit_error is not None:
                raise circuit_error
            return self._invoke_uncached(
                messages,
                stream=stream,
                timeout=timeout,
                max_retries=max_retries,
                output_dir=output_dir,
                mode=mode,
                budget_reservation=budget_reservation,
            )
        with cache.locked(key):
            cached = cache.get(key)
            if cached is not None and not stream:
                usage = dict(cached.get("usage") or {})
                source_tokens = int(usage.get("total_tokens") or 0)
                result = {
                    "content": str(cached.get("content") or ""),
                    "usage": dict(ZERO_USAGE),
                    "prompt_messages": copy.deepcopy(messages),
                    "cache_hit": True,
                }
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=uuid4().hex,
                    provider=provider_name,
                    model=cfg["model"],
                    seed=int(self.llm_overrides.get("seed", 42)),
                    stream=stream,
                    messages=messages,
                    started_at=time.perf_counter(),
                    attempts=0,
                    status="cache_hit",
                    usage=dict(ZERO_USAGE),
                    content=result["content"],
                    event="llm_cache_hit",
                    request_hash=self._request_hash(key),
                    source_total_tokens=source_tokens,
                )
                result["source_usage"] = usage
                result["source_total_tokens"] = source_tokens
                return result
            circuit_error = self._circuit_error(circuit_cache)
            if circuit_error is not None:
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=uuid4().hex,
                    provider=provider_name,
                    model=cfg["model"],
                    seed=int(self.llm_overrides.get("seed", 42)),
                    stream=stream,
                    messages=messages,
                    started_at=time.perf_counter(),
                    attempts=0,
                    status="error",
                    error_type=circuit_error.error_type,
                    error_detail=circuit_error.error_detail,
                    event="llm_circuit_open",
                    request_hash=self._request_hash(key),
                )
                raise circuit_error
            if budget_enabled:
                try:
                    budget_reservation = self._reserve_budget(circuit_cache, messages)
                except LLMBudgetExceeded as error:
                    self._log_llm_call(
                        output_dir=output_dir,
                        call_id=uuid4().hex,
                        provider=provider_name,
                        model=cfg["model"],
                        seed=int(self.llm_overrides.get("seed", 42)),
                        stream=stream,
                        messages=messages,
                        started_at=time.perf_counter(),
                        attempts=0,
                        status="error",
                        error_type=error.error_type,
                        error_detail=str(error),
                        event="llm_budget_rejected",
                    )
                    raise
            try:
                result = self._invoke_uncached(
                    messages,
                    stream=stream,
                    timeout=timeout,
                    max_retries=max_retries,
                    output_dir=output_dir,
                    mode=mode,
                    budget_reservation=budget_reservation,
                )
            except LLMTransportError as error:
                if budget_reservation is not None:
                    self._release_budget(circuit_cache, budget_reservation)
                if isinstance(error, LLMBudgetExceeded):
                    raise
                self._trip_circuit(circuit_cache, error)
                raise
            except Exception:
                if budget_reservation is not None:
                    self._release_budget(circuit_cache, budget_reservation)
                raise
            self._clear_circuit(circuit_cache)
            if budget_reservation is not None:
                self._settle_budget(
                    circuit_cache,
                    budget_reservation,
                    usage=result.get("usage") or {},
                    completion_text=str(result.get("content") or ""),
                )
            if not stream:
                cache.set(key, {"content": result.get("content"), "usage": result.get("usage")})
            return result

    def _invoke_uncached(self, messages: List[Dict[str, Any]], stream: bool = False,
                timeout: Optional[float] = None, max_retries: int = 3, output_dir: Optional[str] = None,
                mode: Optional[str] = None, budget_reservation: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        _, provider_name = resolve_request_provider(
            messages,
            mode,
            self.active_text_provider,
            self.active_vision_provider,
        )

        cfg = self._load_provider(provider_name)
        client: OpenAI = cfg['client']
        model = cfg['model']
        temperature = cfg['temperature']
        seed = int(self.llm_overrides.get("seed", 42))
        request_timeout = timeout if timeout is not None else self.llm_overrides.get("timeout_seconds")
        request_key = self._request_cache_key(
            provider=provider_name,
            model=model,
            temperature=temperature,
            seed=seed,
            stream=stream,
            mode=mode,
            messages=messages,
        )
        request_hash = self._request_hash(request_key)

        notify_llm_start(self.callbacks, provider_name, messages)
        
        retry_count = 0
        call_id = uuid4().hex
        started_at = time.perf_counter()
        last_error: Exception | None = None
        while retry_count < max_retries:
            try:
                response = client.chat.completions.create(**build_chat_request_kwargs(
                    model=model,
                    messages=messages,
                    temperature=temperature,
                    stream=stream,
                    timeout=request_timeout,
                    seed=seed,
                    max_tokens=int(budget_reservation["max_output_tokens"]) if budget_reservation else None,
                    **self._request_options(),
                ))
                
                if stream:
                    collected_chunks = []
                    collected_content = ""
                    
                    for chunk in response:
                        collected_chunks.append(chunk)
                        try:
                            if chunk.choices and chunk.choices[0].delta.content:
                                content_chunk = chunk.choices[0].delta.content
                                collected_content += content_chunk
                                notify_llm_new_token(self.callbacks, content_chunk)
                        except Exception:
                            continue
                    
                    result = build_stream_completion_result(collected_content, messages)
                else:
                    result = build_chat_completion_result(response, messages)
                
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=call_id,
                    provider=provider_name,
                    model=model,
                    seed=seed,
                    stream=stream,
                    messages=messages,
                    started_at=started_at,
                    attempts=retry_count + 1,
                    status="success",
                    usage=result['usage'],
                    content=result['content'],
                    request_hash=request_hash,
                )
                
                notify_llm_end(self.callbacks, model, result)
                
                return result
                
            except openai.APIStatusError as e:
                last_error = e
                retry_count += 1
                non_retryable = getattr(e, "status_code", None) in {402, 401, 403, 404}
                if non_retryable or retry_count >= max_retries:
                    self._log_llm_call(
                        output_dir=output_dir,
                        call_id=call_id,
                        provider=provider_name,
                        model=model,
                        seed=seed,
                        stream=stream,
                        messages=messages,
                        started_at=started_at,
                        attempts=retry_count,
                        status="error",
                        error_type=type(e).__name__,
                        error_detail=str(e),
                        request_hash=request_hash,
                    )
                    raise LLMTransportError(
                        f"LLM transport failed after {retry_count} attempt(s): {e}",
                        error_type=type(e).__name__,
                        error_detail=str(e),
                    ) from e
                wait_time = 2 ** retry_count
                if retry_count < max_retries:
                    time.sleep(wait_time)

            except (openai.APIError, openai.APIConnectionError, openai.RateLimitError) as e:
                last_error = e
                retry_count += 1
                wait_time = 2 ** retry_count
                if retry_count < max_retries:
                    time.sleep(wait_time)
                
            except Exception as e:
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=call_id,
                    provider=provider_name,
                    model=model,
                    seed=seed,
                    stream=stream,
                    messages=messages,
                    started_at=started_at,
                    attempts=retry_count + 1,
                    status="error",
                    error_type=type(e).__name__,
                    error_detail=str(e),
                )
                raise

        self._log_llm_call(
            output_dir=output_dir,
            call_id=call_id,
            provider=provider_name,
            model=model,
            seed=seed,
            stream=stream,
            messages=messages,
            started_at=started_at,
            attempts=retry_count,
            status="error",
            error_type=type(last_error).__name__ if last_error is not None else "RetryLimitExceeded",
            error_detail=str(last_error) if last_error is not None else "",
            request_hash=request_hash,
        )
        raise LLMTransportError(
            f"Failed to get response from LLM after {max_retries} retries.",
            error_type=type(last_error).__name__ if last_error is not None else "RetryLimitExceeded",
            error_detail=str(last_error) if last_error is not None else "",
        )

    async def ainvoke(self, messages: List[Dict[str, Any]], stream: bool = False,
                timeout: Optional[float] = None, max_retries: int = 3, output_dir: Optional[str] = None,
                mode: Optional[str] = None) -> Dict[str, Any]:
        cache = self._request_cache(output_dir)
        circuit_cache = self._circuit_cache(output_dir)
        budget_reservation = None
        budget_enabled = bool(self.llm_overrides.get("budget_usd"))
        if budget_enabled and (cache is None or circuit_cache.path is None):
            raise LLMBudgetExceeded("LLM budget requires a persistent request cache")
        if cache is not None:
            _, provider_name = resolve_request_provider(
                messages,
                mode,
                self.active_text_provider,
                self.active_vision_provider,
            )
            cfg = self._load_provider(provider_name)
            key = self._request_cache_key(
                provider=provider_name,
                model=cfg["model"],
                temperature=cfg["temperature"],
                seed=int(self.llm_overrides.get("seed", 42)),
                stream=stream,
                mode=mode,
                messages=messages,
            )
            cached = cache.get(key)
            if cached is not None and not stream:
                usage = dict(cached.get("usage") or {})
                result = {
                    "content": str(cached.get("content") or ""),
                    "usage": dict(ZERO_USAGE),
                    "prompt_messages": copy.deepcopy(messages),
                    "cache_hit": True,
                    "source_usage": usage,
                    "source_total_tokens": int(usage.get("total_tokens") or 0),
                }
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=uuid4().hex,
                    provider=provider_name,
                    model=cfg["model"],
                    seed=int(self.llm_overrides.get("seed", 42)),
                    stream=stream,
                    messages=messages,
                    started_at=time.perf_counter(),
                    attempts=0,
                    status="cache_hit",
                    usage=dict(ZERO_USAGE),
                content=result["content"],
                event="llm_cache_hit",
                request_hash=self._request_hash(key),
                source_total_tokens=int(usage.get("total_tokens") or 0),
            )
                return result
            circuit_error = self._circuit_error(circuit_cache)
            if circuit_error is not None:
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=uuid4().hex,
                    provider=provider_name,
                    model=cfg["model"],
                    seed=int(self.llm_overrides.get("seed", 42)),
                    stream=stream,
                    messages=messages,
                    started_at=time.perf_counter(),
                    attempts=0,
                    status="error",
                    error_type=circuit_error.error_type,
                    error_detail=circuit_error.error_detail,
                    event="llm_circuit_open",
                    request_hash=self._request_hash(key),
                )
                raise circuit_error
            if budget_enabled:
                try:
                    budget_reservation = self._reserve_budget(circuit_cache, messages)
                except LLMBudgetExceeded as error:
                    self._log_llm_call(
                        output_dir=output_dir,
                        call_id=uuid4().hex,
                        provider=provider_name,
                        model=cfg["model"],
                        seed=int(self.llm_overrides.get("seed", 42)),
                        stream=stream,
                        messages=messages,
                        started_at=time.perf_counter(),
                        attempts=0,
                        status="error",
                        error_type=error.error_type,
                        error_detail=str(error),
                        event="llm_budget_rejected",
                    )
                    raise
            try:
                result = await self._ainvoke_uncached(
                    messages,
                    stream=stream,
                    timeout=timeout,
                    max_retries=max_retries,
                    output_dir=output_dir,
                    mode=mode,
                    budget_reservation=budget_reservation,
                )
            except LLMTransportError as error:
                if budget_reservation is not None:
                    self._release_budget(circuit_cache, budget_reservation)
                if isinstance(error, LLMBudgetExceeded):
                    raise
                self._trip_circuit(circuit_cache, error)
                raise
            except Exception:
                if budget_reservation is not None:
                    self._release_budget(circuit_cache, budget_reservation)
                raise
            self._clear_circuit(circuit_cache)
            if budget_reservation is not None:
                self._settle_budget(
                    circuit_cache,
                    budget_reservation,
                    usage=result.get("usage") or {},
                    completion_text=str(result.get("content") or ""),
                )
            if not stream:
                cache.set(key, {"content": result.get("content"), "usage": result.get("usage")})
            return result
        circuit_error = self._circuit_error(circuit_cache)
        if circuit_error is not None:
            raise circuit_error
        return await self._ainvoke_uncached(
            messages,
            stream=stream,
            timeout=timeout,
            max_retries=max_retries,
            output_dir=output_dir,
            mode=mode,
        )

    async def _ainvoke_uncached(self, messages: List[Dict[str, Any]], stream: bool = False,
                timeout: Optional[float] = None, max_retries: int = 3, output_dir: Optional[str] = None,
                mode: Optional[str] = None, budget_reservation: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        _, provider_name = resolve_request_provider(
            messages,
            mode,
            self.active_text_provider,
            self.active_vision_provider,
        )

        cfg = self._load_provider(provider_name)
        client: AsyncOpenAI = cfg['async_client']
        model = cfg['model']
        temperature = cfg['temperature']
        seed = int(self.llm_overrides.get("seed", 42))
        request_timeout = timeout if timeout is not None else self.llm_overrides.get("timeout_seconds")
        request_key = self._request_cache_key(
            provider=provider_name,
            model=model,
            temperature=temperature,
            seed=seed,
            stream=stream,
            mode=mode,
            messages=messages,
        )
        request_hash = self._request_hash(request_key)

        notify_llm_start(self.callbacks, provider_name, messages)
        
        retry_count = 0
        call_id = uuid4().hex
        started_at = time.perf_counter()
        last_error: Exception | None = None
        while retry_count < max_retries:
            try:
                response = await client.chat.completions.create(**build_chat_request_kwargs(
                    model=model,
                    messages=messages,
                    temperature=temperature,
                    stream=stream,
                    timeout=request_timeout,
                    seed=seed,
                    max_tokens=int(budget_reservation["max_output_tokens"]) if budget_reservation else None,
                    **self._request_options(),
                ))
                
                if stream:
                    collected_chunks = []
                    collected_content = ""
                    
                    async for chunk in response:
                        collected_chunks.append(chunk)
                        try:
                            if chunk.choices and chunk.choices[0].delta.content:
                                content_chunk = chunk.choices[0].delta.content
                                collected_content += content_chunk
                                notify_llm_new_token(self.callbacks, content_chunk)
                        except Exception:
                            continue
                    
                    result = build_stream_completion_result(collected_content, messages)
                else:
                    result = build_chat_completion_result(response, messages)
                
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=call_id,
                    provider=provider_name,
                    model=model,
                    seed=seed,
                    stream=stream,
                    messages=messages,
                    started_at=started_at,
                    attempts=retry_count + 1,
                    status="success",
                    usage=result['usage'],
                    content=result['content'],
                    request_hash=request_hash,
                )
                
                notify_llm_end(self.callbacks, model, result)
                
                return result
                
            except openai.APIStatusError as e:
                last_error = e
                retry_count += 1
                non_retryable = getattr(e, "status_code", None) in {401, 402, 403, 404}
                if non_retryable or retry_count >= max_retries:
                    self._log_llm_call(
                        output_dir=output_dir,
                        call_id=call_id,
                        provider=provider_name,
                        model=model,
                        seed=seed,
                        stream=stream,
                        messages=messages,
                        started_at=started_at,
                        attempts=retry_count,
                        status="error",
                        error_type=type(e).__name__,
                        error_detail=str(e),
                        request_hash=request_hash,
                    )
                    raise LLMTransportError(
                        f"LLM transport failed after {retry_count} attempt(s): {e}",
                        error_type=type(e).__name__,
                        error_detail=str(e),
                    ) from e
                wait_time = 2 ** retry_count
                if retry_count < max_retries:
                    await asyncio.sleep(wait_time)

            except (openai.APIError, openai.APIConnectionError, openai.RateLimitError) as e:
                last_error = e
                retry_count += 1
                wait_time = 2 ** retry_count
                if retry_count < max_retries:
                    await asyncio.sleep(wait_time)
                
            except Exception as e:
                self._log_llm_call(
                    output_dir=output_dir,
                    call_id=call_id,
                    provider=provider_name,
                    model=model,
                    seed=seed,
                    stream=stream,
                    messages=messages,
                    started_at=started_at,
                    attempts=retry_count + 1,
                    status="error",
                    error_type=type(e).__name__,
                    error_detail=str(e),
                )
                raise

        self._log_llm_call(
            output_dir=output_dir,
            call_id=call_id,
            provider=provider_name,
            model=model,
            seed=seed,
            stream=stream,
            messages=messages,
            started_at=started_at,
            attempts=retry_count,
            status="error",
            error_type=type(last_error).__name__ if last_error is not None else "RetryLimitExceeded",
            error_detail=str(last_error) if last_error is not None else "",
            request_hash=request_hash,
        )
        raise LLMTransportError(
            f"Failed to get response from LLM after {max_retries} retries.",
            error_type=type(last_error).__name__ if last_error is not None else "RetryLimitExceeded",
            error_detail=str(last_error) if last_error is not None else "",
        )

def reset_llm_circuit(cache_dir: Path) -> Path:
    cache_path = cache_dir / "llm_request_cache.sqlite"
    JsonCache(cache_path, namespace="llm:circuit").set(
        {"kind": "circuit_breaker"},
        {"state": "closed", "opened_at": None, "open_until": 0, "permanent": False},
    )
    return cache_path


if __name__ == "__main__":
    llm_client = LLMClient()
    
    test_message = [{"role": "user", "content": "Hello, please briefly introduce yourself."}]
    
    response = llm_client(test_message,mode='text')
    print(f"\nLLM response:\n{response['content']}\n")
    print(f"\nPrompt messages:\n{response['prompt_messages']}\n")
    print(f"\nToken usage:\n{response['usage']}\n")
    print(f"Token usage:\n{response['usage']}\n")
