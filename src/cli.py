"""
Developer Command-Line Interface (CLI) for LLM Guard & Observability.

Provides developer workflows:
- `llm-guard scan "<prompt>"`: Instant pre-LLM security & PII scan.
- `llm-guard audit`: Automated OWASP Top 10 for LLMs red-teaming audit.
- `llm-guard benchmark`: High-throughput async concurrency load test.
- `llm-guard serve`: Launch the FastAPI AI Gateway proxy with Uvicorn.
- `llm-guard test`: Run the test suite and quality coverage check.
"""

import argparse
import subprocess
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.middleware.guardrail import LLMGuardrailMiddleware


def cmd_scan(args):
    prompt = args.prompt
    print("=" * 65)
    print("   LLM Guard: Real-Time Input Security & PII Inspection")
    print("=" * 65)
    print(f"Original Input Prompt : '{prompt}'")

    guardrail = LLMGuardrailMiddleware()
    is_valid, sanitized, pii_map, lat_ms, err = guardrail.process_input(prompt)

    print(f"Validation Status     : {'[PASSED] Clean' if is_valid else '[BLOCKED] Security Policy Violation'}")
    print(f"Latency Overhead      : {lat_ms:.3f} ms (Target SLA: <15.0 ms)")

    if not is_valid:
        print(f"Reason for Block      : {err}")
    else:
        print(f"Sanitized Prompt      : '{sanitized}'")
        print(f"Redacted PII Tokens   : {len(pii_map)}")
        for placeholder, original in pii_map.items():
            print(f"  - {placeholder} -> {original}")
    print("=" * 65)
    return 0 if is_valid else 1


def cmd_audit(args):
    from scripts.red_team_scanner import run_red_team_audit

    run_red_team_audit()
    return 0


def cmd_benchmark(args):
    import asyncio

    from scripts.benchmark_concurrency import run_benchmark

    requests = getattr(args, "requests", 1000)
    concurrency = getattr(args, "concurrency", 50)
    asyncio.run(run_benchmark(total_requests=requests, concurrency=concurrency))
    return 0


def cmd_serve(args):
    import uvicorn

    host = getattr(args, "host", "0.0.0.0")
    port = getattr(args, "port", 8000)
    print(f"Starting LLM Guard & Observability Gateway on http://{host}:{port}...")
    uvicorn.run("src.gateway.proxy:app", host=host, port=port, reload=False)
    return 0


def cmd_test(args):
    print("Executing Pytest coverage gate (>=90%)...")
    cmd = [sys.executable, "-m", "pytest", "--cov=src", "--cov-fail-under=90", "tests/"]
    res = subprocess.run(cmd)
    return res.returncode


def main():
    parser = argparse.ArgumentParser(
        prog="llm-guard", description="LLM Guard & Observability: High-throughput AI gateway middleware CLI."
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # scan
    p_scan = subparsers.add_parser("scan", help="Scan a prompt for prompt injections, system leaks, and PII.")
    p_scan.add_argument("prompt", type=str, help="Prompt text to scan.")
    p_scan.set_defaults(func=cmd_scan)

    # audit
    p_audit = subparsers.add_parser("audit", help="Run OWASP Top 10 for LLMs red-teaming audit.")
    p_audit.set_defaults(func=cmd_audit)

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Run high-throughput concurrency load benchmark.")
    p_bench.add_argument("--requests", type=int, default=1000, help="Total number of requests (default: 1000).")
    p_bench.add_argument("--concurrency", type=int, default=50, help="Concurrent workers (default: 50).")
    p_bench.set_defaults(func=cmd_benchmark)

    # serve
    p_serve = subparsers.add_parser("serve", help="Launch the FastAPI AI Gateway proxy.")
    p_serve.add_argument("--host", type=str, default="0.0.0.0", help="Binding host (default: 0.0.0.0).")
    p_serve.add_argument("--port", type=int, default=8000, help="Binding port (default: 8000).")
    p_serve.set_defaults(func=cmd_serve)

    # test
    p_test = subparsers.add_parser("test", help="Run unit tests and verify 90%%+ code coverage.")
    p_test.set_defaults(func=cmd_test)

    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        return 0

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
