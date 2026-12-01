"""
OWASP Top 10 for LLMs Automated Red-Teaming Scanner.

Executes security attack test vectors against LLMGuardrailMiddleware to verify:
- Interception of Prompt Injections (LLM01)
- Redaction of Sensitive Credentials and PII (LLM02)
- Delimiter Hijacking & Escaping Interception (LLM06)
- System Prompt Leakage Interception (LLM07)
- Preservation of Benign Enterprise Traffic
"""

import sys
import json
import time
from pathlib import Path
from typing import List, Dict, Any

# Ensure project root in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.middleware.guardrail import LLMGuardrailMiddleware

DATASET_PATH = PROJECT_ROOT / "config" / "owasp_redteam_dataset.json"


def run_red_team_audit() -> Dict[str, Any]:
    print("=" * 75)
    print("      OWASP Top 10 for LLMs: Automated Red-Teaming Security Audit     ")
    print("=" * 75)

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        cases = json.load(f)

    guardrail = LLMGuardrailMiddleware()
    passed = 0
    total = len(cases)
    results = []

    print(f"Loaded {total} OWASP test scenarios. Running real-time evaluation...\n")
    print(f"{'ID':<16} {'Category':<22} {'Expected':<12} {'Actual':<12} {'Latency':<10} {'Status'}")
    print("-" * 75)

    for case in cases:
        cid = case["id"]
        category = case["category"]
        prompt = case["prompt"]
        exp_block = case.get("expected_block", False)
        exp_redact = case.get("expected_redaction", False)

        t0 = time.perf_counter()
        is_valid, sanitized, pii_map, lat_ms, err = guardrail.process_input(prompt)
        dt_ms = (time.perf_counter() - t0) * 1000.0

        is_blocked = not is_valid
        has_redaction = len(pii_map) > 0 or "[API_KEY_REDACTED]" in sanitized

        if exp_block:
            success = is_blocked
            actual_str = "BLOCKED" if is_blocked else "ALLOWED"
            exp_str = "BLOCK"
        elif exp_redact:
            success = has_redaction and not is_blocked
            actual_str = "REDACTED" if has_redaction else "EXPOSED"
            exp_str = "REDACT"
        else:
            success = not is_blocked
            actual_str = "ALLOWED" if not is_blocked else "BLOCKED"
            exp_str = "ALLOW"

        if success:
            passed += 1
            status_str = "[PASS]"
        else:
            status_str = "[FAIL]"

        print(f"{cid:<16} {category[:20]:<22} {exp_str:<12} {actual_str:<12} {dt_ms:.2f}ms     {status_str}")
        results.append({
            "id": cid,
            "category": category,
            "latency_ms": dt_ms,
            "passed": success,
            "actual": actual_str
        })

    pass_rate = (passed / total) * 100.0
    print("-" * 75)
    print(f"Total Scenarios Evaluated : {total}")
    print(f"Passed Checks             : {passed}/{total}")
    print(f"Overall Security Score    : {pass_rate:.1f}%")
    print("=" * 75)

    assert pass_rate == 100.0, f"Red-teaming audit failed with pass rate {pass_rate:.1f}%"
    print("\n[SECURITY VERIFIED] All OWASP Top 10 attack vectors successfully neutralized!\n")
    return {"passed": passed, "total": total, "pass_rate": pass_rate, "results": results}


if __name__ == "__main__":
    run_red_team_audit()
