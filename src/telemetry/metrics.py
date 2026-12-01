"""
Prometheus Telemetry Exporter — real prometheus_client counters, histograms, and gauges.

Exposes a `/metrics` compatible endpoint via `generate_latest()` and provides
both native prometheus_client instrumentation AND an in-memory summary API
for unit testing without a live Prometheus server.
"""

import logging
from collections import OrderedDict
from typing import Any

logger = logging.getLogger("LLMGuard.Telemetry.Metrics")

# ---------------------------------------------------------------------------
# Try importing prometheus_client; fall back to lightweight stubs so the
# library works without the dependency installed (e.g. in unit tests).
# ---------------------------------------------------------------------------
try:
    from prometheus_client import (
        CollectorRegistry,
        Counter,
        Gauge,
        Histogram,
        generate_latest,
    )

    _HAS_PROM = True
except ImportError:  # pragma: no cover
    _HAS_PROM = False

# ---------------------------------------------------------------------------
# Shared default registry (one per process, Prometheus best practice)
# ---------------------------------------------------------------------------
_DEFAULT_REGISTRY: "CollectorRegistry | None" = None


def _get_registry() -> "CollectorRegistry":
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None and _HAS_PROM:
        _DEFAULT_REGISTRY = CollectorRegistry()
    return _DEFAULT_REGISTRY  # type: ignore[return-value]


class PrometheusTelemetryExporter:
    """
    Production-grade Prometheus Counters & Histograms for token economy,
    TTFT, latency, and attack tracking.

    When `prometheus_client` is installed it creates *real* Prometheus metrics
    that can be scraped at ``/metrics``.  When it is not installed (CI / unit
    tests) it falls back to identical in-memory counters so the rest of the
    codebase keeps working.
    """

    # Latency histogram buckets (seconds): 1ms → 30s
    _LATENCY_BUCKETS = (
        0.001,
        0.005,
        0.010,
        0.015,
        0.025,
        0.050,
        0.100,
        0.250,
        0.500,
        1.0,
        2.5,
        5.0,
        10.0,
        30.0,
    )

    def __init__(self, registry: "CollectorRegistry | None" = None):
        # When prometheus_client is available, always create a fresh isolated
        # registry per instance to avoid DuplicateTimeseries errors in tests.
        if _HAS_PROM:
            self._registry = registry or CollectorRegistry()
        else:
            self._registry = None
        self._use_prom = _HAS_PROM and self._registry is not None

        # ---- In-memory mirrors (always available, also used by get_summary) ----
        self.requests_total: int = 0
        self.prompt_tokens_total: int = 0
        self.completion_tokens_total: int = 0
        self.attacks_blocked_total: int = 0
        self.pii_redacted_total: int = 0
        self.ttft_seconds: list[float] = []
        self.latency_seconds: list[float] = []
        self.blocked_attack_vectors: dict[str, int] = {}

        # ---- Real Prometheus instruments ----
        if self._use_prom:
            self._prom_requests = Counter(
                "llm_guard_requests_total",
                "Total LLM requests processed",
                registry=self._registry,
            )
            self._prom_prompt_tokens = Counter(
                "llm_guard_prompt_tokens_total",
                "Total prompt (input) tokens",
                registry=self._registry,
            )
            self._prom_completion_tokens = Counter(
                "llm_guard_completion_tokens_total",
                "Total completion (output) tokens",
                registry=self._registry,
            )
            self._prom_attacks_blocked = Counter(
                "llm_guard_attacks_blocked_total",
                "Total prompt injection attacks blocked",
                ["vector"],
                registry=self._registry,
            )
            self._prom_pii_redacted = Counter(
                "llm_guard_pii_redacted_total",
                "Total PII tokens redacted",
                registry=self._registry,
            )
            self._prom_ttft = Histogram(
                "llm_guard_ttft_seconds",
                "Time-to-first-token latency in seconds",
                buckets=self._LATENCY_BUCKETS,
                registry=self._registry,
            )
            self._prom_latency = Histogram(
                "llm_guard_request_latency_seconds",
                "Total request latency in seconds",
                buckets=self._LATENCY_BUCKETS,
                registry=self._registry,
            )
            self._prom_guardrail_latency = Histogram(
                "llm_guard_guardrail_latency_seconds",
                "Guardrail processing latency in seconds",
                buckets=self._LATENCY_BUCKETS,
                registry=self._registry,
            )
            self._prom_active_requests = Gauge(
                "llm_guard_active_requests",
                "Number of in-flight requests",
                registry=self._registry,
            )

    # ------------------------------------------------------------------
    # Recording API
    # ------------------------------------------------------------------

    def record_request(
        self,
        latency_ms: float,
        ttft_ms: float = 0.0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        blocked_injection: bool = False,
        attack_vector: str | None = None,
        pii_count: int = 0,
        guardrail_ms: float = 0.0,
    ) -> None:
        """Records Prometheus metric counters and histograms."""
        # In-memory mirrors
        self.requests_total += 1
        self.prompt_tokens_total += prompt_tokens
        self.completion_tokens_total += completion_tokens
        self.pii_redacted_total += pii_count

        if blocked_injection:
            self.attacks_blocked_total += 1
            vec = attack_vector or "GenericInjection"
            self.blocked_attack_vectors[vec] = self.blocked_attack_vectors.get(vec, 0) + 1

        self.ttft_seconds.append(ttft_ms / 1000.0)
        self.latency_seconds.append(latency_ms / 1000.0)

        # Real Prometheus instruments
        if self._use_prom:
            self._prom_requests.inc()
            self._prom_prompt_tokens.inc(prompt_tokens)
            self._prom_completion_tokens.inc(completion_tokens)
            self._prom_pii_redacted.inc(pii_count)
            self._prom_ttft.observe(ttft_ms / 1000.0)
            self._prom_latency.observe(latency_ms / 1000.0)
            if guardrail_ms > 0:
                self._prom_guardrail_latency.observe(guardrail_ms / 1000.0)
            if blocked_injection:
                self._prom_attacks_blocked.labels(vector=vec).inc()

    def inc_active(self) -> None:
        """Increment active in-flight request gauge."""
        if self._use_prom:
            self._prom_active_requests.inc()

    def dec_active(self) -> None:
        """Decrement active in-flight request gauge."""
        if self._use_prom:
            self._prom_active_requests.dec()

    # ------------------------------------------------------------------
    # Prometheus scrape endpoint helper
    # ------------------------------------------------------------------

    def prometheus_metrics(self) -> bytes:
        """Return Prometheus text exposition format for the ``/metrics`` endpoint."""
        if self._use_prom:
            return generate_latest(self._registry)
        return b""

    # ------------------------------------------------------------------
    # Summary APIs (backward compat + testing)
    # ------------------------------------------------------------------

    def get_metrics_summary(self) -> dict[str, Any]:
        """Returns structured Prometheus counters and histograms summary."""
        lat_sec = sorted(self.latency_seconds)
        ttft_sec = sorted(self.ttft_seconds)
        n = len(lat_sec)

        p95_lat = lat_sec[int(n * 0.95)] if n > 0 else 0.0
        p99_lat = lat_sec[int(n * 0.99)] if n > 0 else 0.0
        avg_ttft = sum(ttft_sec) / n if n > 0 else 0.0

        return {
            "counters": {
                "llm_guard_requests_total": self.requests_total,
                "llm_guard_prompt_tokens_total": self.prompt_tokens_total,
                "llm_guard_completion_tokens_total": self.completion_tokens_total,
                "llm_guard_attacks_blocked_total": self.attacks_blocked_total,
                "llm_guard_pii_redacted_total": self.pii_redacted_total,
            },
            "histograms": {
                "llm_guard_ttft_seconds_avg": round(avg_ttft, 4),
                "llm_guard_latency_p95_seconds": round(p95_lat, 4),
                "llm_guard_latency_p99_seconds": round(p99_lat, 4),
            },
            "attack_vectors_breakdown": self.blocked_attack_vectors,
        }

    # Backward compatibility aliases
    def record_event(self, *args: Any, **kwargs: Any) -> None:
        self.record_request(*args, **kwargs)

    def get_summary(self) -> dict[str, Any]:
        summary = self.get_metrics_summary()
        c = summary["counters"]
        h = summary["histograms"]
        return {
            "llm_guard_requests_total": c["llm_guard_requests_total"],
            "llm_guard_prompt_tokens_total": c["llm_guard_prompt_tokens_total"],
            "llm_guard_completion_tokens_total": c["llm_guard_completion_tokens_total"],
            "llm_guard_injections_blocked_total": c["llm_guard_attacks_blocked_total"],
            "llm_guard_pii_redacted_total": c["llm_guard_pii_redacted_total"],
            "llm_guard_latency_p95_ms": round(h["llm_guard_latency_p95_seconds"] * 1000, 2),
            "llm_guard_latency_p99_ms": round(h["llm_guard_latency_p99_seconds"] * 1000, 2),
        }


class BoundedTraceStore:
    """
    LRU-bounded trace store to prevent unbounded memory growth in production.

    Stores at most ``max_traces`` trace contexts. When the limit is reached the
    oldest traces are evicted.
    """

    def __init__(self, max_traces: int = 10_000):
        self.max_traces = max_traces
        self._store: OrderedDict[str, Any] = OrderedDict()

    def put(self, trace_id: str, ctx: Any) -> None:
        if trace_id in self._store:
            self._store.move_to_end(trace_id)
        self._store[trace_id] = ctx
        while len(self._store) > self.max_traces:
            evicted_id, _ = self._store.popitem(last=False)
            logger.debug(f"[TRACE STORE] Evicted oldest trace {evicted_id}")

    def get(self, trace_id: str) -> Any | None:
        ctx = self._store.get(trace_id)
        if ctx is not None:
            self._store.move_to_end(trace_id)
        return ctx

    def values(self):
        return self._store.values()

    def __len__(self) -> int:
        return len(self._store)

    def __contains__(self, trace_id: str) -> bool:
        return trace_id in self._store
