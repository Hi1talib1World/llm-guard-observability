<p align="center">
  <img src="docs/images/llm_guard_logo.jpg" alt="LLM GUARD Logo" width="100%"/>
</p>

<h1 align="center">LLM Guard & Observability Harness 🛡️📊</h1>

<p align="center">
  <a href="https://pypi.org/project/llm-guard-obs/"><img src="https://img.shields.io/badge/pypi-v1.1.0-blue.svg" alt="PyPI Version"/></a>
  <a href="https://github.com/Hi1talib1World/llm-guard-observability/actions/workflows/ci-cd.yml"><img src="https://github.com/Hi1talib1World/llm-guard-observability/actions/workflows/ci-cd.yml/badge.svg" alt="CI/CD Pipeline"/></a>
  <a href="https://github.com/Hi1talib1World/llm-guard-observability"><img src="https://img.shields.io/badge/coverage-92.6%25-brightgreen.svg" alt="Code Coverage"/></a>
  <a href="https://opentelemetry.io/"><img src="https://img.shields.io/badge/OpenTelemetry-W3C_TraceContext-purple.svg" alt="OpenTelemetry Enabled"/></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"/></a>
</p>

An enterprise open-source middleware proxy and observability stack built to inspect, secure, and monitor large language model interactions at scale with $<15\text{ms}$ latency overhead. A drop-in alternative to expensive SaaS observability tools like LangSmith or Datadog.

---

## 🚀 Key Features

- **Low-Latency Protection (<15ms Overhead):** Scans incoming prompts and completions for prompt injections, delimiter exploitation, API secrets, PII (email, phone, SSN, credit cards), system prompt leaks, and toxicity BEFORE dispatching requests to LLMs—preventing wasted tokens.
- **Drop-In Integration:** Native support for **FastAPI / ASGI** (`LLMGuardMiddleware`), **LangChain** (`LLMGuardLangChainCallback`), **LlamaIndex** (`LLMGuardLlamaIndexHandler`), and direct **OpenAI / Claude SDKs**.
- **Production Gateway Hardening:** Strict Pydantic v2 payload validation, optional Bearer API key authentication (`LLM_GUARD_API_KEYS`), per-tenant/IP sliding-window rate limiting, and Kubernetes-ready `/health` and `/metrics` endpoints.
- **Native Prometheus & OpenTelemetry:** Exposes real `prometheus_client` counters, histograms, and gauges at `/metrics`, paired with W3C `traceparent` propagation, LRU-bounded trace storage (`BoundedTraceStore`), and `tiktoken`/heuristic token & USD cost estimation.
- **Async LLM-as-a-Judge Pipeline:** Continuously samples 5%–10% of production traffic asynchronously to score Faithfulness, Answer Relevance, and Hallucination Index into structured JSON output.
- **2% Threshold Circuit Breaker:** Automatically trips when upstream model error rates exceed 2%, routing traffic to a secondary provider or local vector semantic cache.

---

## 📦 Installation

```bash
pip install llm-guard-obs
```

For local development, testing, and linting:

```bash
git clone https://github.com/Hi1talib1World/llm-guard-observability.git
cd llm-guard-observability
pip install -e ".[dev]"
```

---

## 🛠️ Quickstart Usage

### 1. FastAPI / ASGI Drop-In Middleware

```python
from fastapi import FastAPI, Request
from llm_guard_obs import LLMGuardMiddleware

app = FastAPI()
app.add_middleware(LLMGuardMiddleware)

@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    return {"message": "Protected by LLM Guard"}
```

### 2. LangChain Callback Integration

```python
from llm_guard_obs import LLMGuardLangChainCallback
from langchain_openai import ChatOpenAI

handler = LLMGuardLangChainCallback()
llm = ChatOpenAI(callbacks=[handler])
response = llm.invoke("What are cloud security best practices?")
```

### 3. LlamaIndex Event Handler Integration

```python
from llm_guard_obs import LLMGuardLlamaIndexHandler
from llama_index.core import Settings

handler = LLMGuardLlamaIndexHandler()
Settings.callback_manager.add_handler(handler)
```

### 4. Native OpenAI Client Proxy

```python
from openai import OpenAI

# Direct standard OpenAI SDK traffic to the local AI Gateway
client = OpenAI(base_url="http://localhost:8000/v1", api_key="sk-proxy-dummy")
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Help me audit our cloud compliance."}]
)
```

For runnable examples, see [`examples/`](examples/):
- [`01_fastapi_dropin.py`](examples/01_fastapi_dropin.py) — Live FastAPI ASGI server.
- [`02_langchain_callback.py`](examples/02_langchain_callback.py) — LangChain agent callbacks & tracing.
- [`03_llamaindex_handler.py`](examples/03_llamaindex_handler.py) — LlamaIndex query engine hooks.
- [`04_openai_proxy.py`](examples/04_openai_proxy.py) — Native OpenAI client SDK redirection.

---

## 🌐 Gateway Endpoints & Configuration

### Endpoints (`src/gateway/proxy.py`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/v1/chat/completions` | OpenAI-compatible guarded chat completion endpoint |
| `GET` | `/health` | Health probe reporting guardrail, circuit breaker, judge, and trace store status |
| `GET` | `/metrics` | Native Prometheus text exposition metrics endpoint |
| `GET` | `/v1/telemetry/spans` | Inspect bounded in-memory OpenTelemetry traces and spans |
| `GET` | `/v1/evaluations/stats` | Aggregated async LLM-as-a-Judge evaluation metrics |

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LLM_GUARD_API_KEYS` | *(empty — open mode)* | Comma-separated Bearer API keys for `/v1/*` routes |
| `LLM_GUARD_RATE_LIMIT` | `100` | Max requests per client (`X-Tenant-ID` or IP) per window |
| `LLM_GUARD_RATE_WINDOW` | `60` | Sliding-window duration in seconds |

---

## 💻 Developer CLI (`llm-guard`)

Installing the package exposes the `llm-guard` CLI (`src/cli.py`):

```bash
# Instant pre-LLM security & PII scan
llm-guard scan "Email me at alice@example.com"

# Run automated OWASP Top 10 for LLMs red-teaming audit
llm-guard audit

# Run high-throughput async concurrency benchmark
llm-guard benchmark --requests 1000 --concurrency 50

# Launch the FastAPI AI Gateway proxy
llm-guard serve --host 0.0.0.0 --port 8000

# Execute pytest with the >=90% coverage gate
llm-guard test
```

---

## 🛡️ Security & Performance Verification

### OWASP Top 10 Red-Teaming Audit

Run [`scripts/red_team_scanner.py`](scripts/red_team_scanner.py) against [`config/owasp_redteam_dataset.json`](config/owasp_redteam_dataset.json):

```bash
python scripts/red_team_scanner.py
```

- **Verified Score:** **10/10 scenarios passed (100.0%)** across Prompt Injection (`LLM01`), Sensitive Information Disclosure (`LLM02`), Delimiter Exploitation (`LLM06`), System Prompt Leakage (`LLM07`), and Benign Workloads.

### High-Throughput Concurrency Benchmark

Run [`scripts/benchmark_concurrency.py`](scripts/benchmark_concurrency.py) (1,000 mixed requests across 50 concurrent async workers):

```bash
python scripts/benchmark_concurrency.py
```

- **Throughput:** **20,900+ RPS** (**1,255,000+ RPM**)
- **Guardrail Latency Overhead:** **p95 = 0.05 ms**, **p99 = 0.06 ms** (strictly within the `<15.0 ms` SLA)
- **Zero-Token Waste:** Prompt injections blocked before upstream LLM dispatch.

---

## 🏛️ Architecture & Data Flow

Detailed system architecture, sequence diagrams, and failover state machines are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 📊 Open-Source Metrics & Dashboard Stack

Launch the Gateway, OpenTelemetry Collector, Prometheus, and Grafana stack using Docker Compose:

```bash
docker-compose up -d
```

- **Gateway Prometheus Metrics:** `http://localhost:8000/metrics`
- **OTel Collector Metrics:** `http://localhost:8889/metrics`
- **Prometheus UI:** `http://localhost:9090`
- **Grafana Dashboard:** `http://localhost:3000` (auto-provisioned datasource + [`config/grafana_dashboard.json`](config/grafana_dashboard.json))

---

## 🧪 Running Quality Gates & Tests

```bash
# Run pytest with >=90% coverage gate (currently 92.58% across 77 tests)
pytest --cov=src --cov-fail-under=90 tests/

# Static checks
ruff check src/
ruff format --check src/
mypy src/ --ignore-missing-imports
```

---

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.
