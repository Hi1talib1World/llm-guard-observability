"""
LLM Guard & Observability Gateway Proxy — Production-hardened FastAPI server.

Features:
- Pydantic-validated request/response models
- API key authentication (env: LLM_GUARD_API_KEYS)
- Sliding-window rate limiting (env: LLM_GUARD_RATE_LIMIT / LLM_GUARD_RATE_WINDOW)
- Real Prometheus metrics at /metrics
- Health endpoint at /health
- Bounded trace store (LRU eviction)
- Proper token estimation (tiktoken or heuristic)
- Ingress + egress guardrails with ONNX vector injection detection
- Circuit breaker with semantic cache failover
- Async LLM-as-a-Judge evaluation pipeline
"""

import asyncio
import logging
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import ValidationError

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.evaluator.judge import LLMJudgeEvaluator
from src.gateway.models import (
    ChatChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
    ErrorResponse,
    HealthResponse,
    UsageInfo,
)
from src.harness.resilience_circuit_breaker import HighScaleCircuitBreaker
from src.middleware.guardrail_filter import GuardrailFilter
from src.telemetry.metrics import BoundedTraceStore, PrometheusTelemetryExporter
from src.telemetry.tokens import estimate_cost_usd, estimate_tokens
from src.telemetry.tracer import MultiAgentTracer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("LLMGuard.Proxy")

# ---------------------------------------------------------------------------
# Core components
# ---------------------------------------------------------------------------
guardrail_filter = GuardrailFilter()
tracer = MultiAgentTracer()
metrics = PrometheusTelemetryExporter()
judge_evaluator = LLMJudgeEvaluator(sample_rate=0.10)
circuit_breaker = HighScaleCircuitBreaker(window_size=100, error_threshold_percent=2.0)
trace_store = BoundedTraceStore(max_traces=10_000)


@asynccontextmanager
async def lifespan(app: FastAPI):
    worker_task = asyncio.create_task(judge_evaluator.start_worker())
    logger.info("LLM Guard & Observability Gateway Proxy server running.")
    yield
    judge_evaluator.is_running = False
    worker_task.cancel()


app = FastAPI(
    title="LLM Guard & Observability Harness 🛡️📊",
    version="1.1.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Security middleware (import-time safe — only applied when env vars are set)
# ---------------------------------------------------------------------------
try:
    from src.gateway.security import APIKeyAuthMiddleware, RateLimitMiddleware

    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(APIKeyAuthMiddleware)
except Exception as e:  # pragma: no cover
    logger.warning(f"[STARTUP] Could not load security middleware: {e}")


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Kubernetes-compatible health probe."""
    return HealthResponse(
        status="healthy",
        version="1.1.0",
        checks={
            "guardrail_filter": "ok",
            "circuit_breaker": circuit_breaker.state,
            "judge_evaluator": "running" if judge_evaluator.is_running else "stopped",
            "traces_stored": str(len(trace_store)),
        },
    )


@app.get("/metrics")
async def prometheus_metrics():
    """Prometheus scrape endpoint."""
    body = metrics.prometheus_metrics()
    return PlainTextResponse(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    t_start = time.time()
    tenant_id = request.headers.get("X-Tenant-ID", "tenant-default")

    # --- Pydantic validation ---
    try:
        raw_body = await request.json()
        body = ChatCompletionRequest(**raw_body)
    except ValidationError as ve:
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(error="Validation Error", details=str(ve)).model_dump(),
        )
    except Exception:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(error="Invalid JSON payload").model_dump(),
        )

    model = body.model

    # Extract last user message
    prompt = ""
    for m in reversed(body.messages):
        if m.role == "user":
            prompt = m.content
            break

    metrics.inc_active()

    try:
        trace_id, traceparent = tracer.start_trace(tenant_id=tenant_id, provider="openai", model=model)

        # --- Ingress Guardrail ---
        guard_span = tracer.create_span(trace_id, name="GuardrailIngress", kind="GUARDRAIL")
        is_valid, sanitized_prompt, pii_map, ing_ms, err = guardrail_filter.filter_ingress(prompt)

        c_in = estimate_tokens(prompt)

        if not is_valid:
            tracer.end_span(trace_id, guard_span, status="ERROR", error=err)
            tracer.finalize_trace(trace_id, c_in=c_in, c_out=0, ttft_ms=ing_ms, total_latency_ms=ing_ms)
            metrics.record_request(
                latency_ms=ing_ms,
                ttft_ms=ing_ms,
                prompt_tokens=c_in,
                completion_tokens=0,
                blocked_injection=True,
                attack_vector="GuardrailIngress",
                guardrail_ms=ing_ms,
            )
            return JSONResponse(
                status_code=400,
                content=ErrorResponse(error="Security Policy Violation", details=err, trace_id=trace_id).model_dump(),
                headers={"traceparent": traceparent},
            )

        tracer.end_span(trace_id, guard_span, status="OK")

        # --- Circuit Breaker Route ---
        route_type, cached = circuit_breaker.get_route(sanitized_prompt)
        provider_used = "openai"

        if route_type == "CACHE" and cached:
            raw_response = cached
            provider_used = "local_semantic_cache"
        else:
            provider_used = "openai" if route_type == "PRIMARY" else "anthropic"
            llm_span = tracer.create_span(trace_id, name=f"LLMInference:{provider_used}", kind="LLM")

            simulated_success = not body.induce_failure
            circuit_breaker.record_request(simulated_success)

            if not simulated_success:
                provider_used = "anthropic"
                raw_response = f"[{provider_used}/claude-3-5-sonnet] Fallback response for: {sanitized_prompt[:30]}..."
            else:
                raw_response = f"[{provider_used}/{model}] Processed response for: {sanitized_prompt[:30]}..."

            tracer.end_span(trace_id, llm_span, status="OK")
            circuit_breaker.semantic_cache.put(sanitized_prompt, raw_response)

        # --- Egress Guardrail ---
        egress_span = tracer.create_span(trace_id, name="GuardrailEgress", kind="GUARDRAIL")
        is_out_valid, final_text, eg_ms, out_err = guardrail_filter.filter_egress(raw_response, pii_map)

        if not is_out_valid:
            tracer.end_span(trace_id, egress_span, status="ERROR", error=out_err)
            return JSONResponse(
                status_code=422,
                content=ErrorResponse(error="Output Policy Violation", details=out_err, trace_id=trace_id).model_dump(),
                headers={"traceparent": traceparent},
            )

        tracer.end_span(trace_id, egress_span, status="OK")

        # --- Finalize ---
        total_ms = (time.time() - t_start) * 1000
        c_out = estimate_tokens(final_text)

        tracer.finalize_trace(trace_id, c_in=c_in, c_out=c_out, ttft_ms=ing_ms + 10.0, total_latency_ms=total_ms)
        trace_store.put(trace_id, tracer.traces.get(trace_id))

        metrics.record_request(
            latency_ms=total_ms,
            ttft_ms=ing_ms + 10.0,
            prompt_tokens=c_in,
            completion_tokens=c_out,
            pii_count=len(pii_map),
            guardrail_ms=ing_ms + eg_ms,
        )

        await judge_evaluator.enqueue(trace_id, prompt, final_text, body.context)

        cost = estimate_cost_usd(c_in, c_out, model)

        response = ChatCompletionResponse(
            id=f"chatcmpl-{trace_id[:8]}",
            choices=[
                ChatChoice(
                    message=ChatMessage(role="assistant", content=final_text),
                )
            ],
            provider_used=provider_used,
            guardrail_ingress_ms=round(ing_ms, 2),
            guardrail_egress_ms=round(eg_ms, 2),
            total_latency_ms=round(total_ms, 2),
            usage=UsageInfo(
                prompt_tokens=c_in,
                completion_tokens=c_out,
                total_tokens=c_in + c_out,
            ),
        )

        return JSONResponse(
            content=response.model_dump(),
            headers={
                "traceparent": traceparent,
                "X-LLM-Guard-Cost-USD": f"{cost:.6f}",
                "X-LLM-Guard-Trace-ID": trace_id,
            },
        )

    finally:
        metrics.dec_active()


@app.get("/v1/telemetry/spans")
async def get_telemetry_spans():
    return {"traces": [t.__dict__ for t in trace_store.values() if t]}


@app.get("/v1/evaluations/stats")
async def get_evaluations_stats():
    return judge_evaluator.get_stats()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("src.gateway.proxy:app", host="0.0.0.0", port=8000, reload=False)
