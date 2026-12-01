"""
Token estimation utilities.

Provides a fast, dependency-free token count estimator that approximates
tiktoken cl100k_base tokenization (GPT-4/GPT-3.5) without requiring the
tiktoken library.  Falls back to tiktoken when available.
"""

import logging
import re

logger = logging.getLogger("LLMGuard.TokenEstimator")

# Try to use tiktoken if available
try:
    import tiktoken

    _ENCODER = tiktoken.get_encoding("cl100k_base")
    _HAS_TIKTOKEN = True
except ImportError:
    _HAS_TIKTOKEN = False
    _ENCODER = None

# Pre-compiled regex for fast heuristic tokenization
_WORD_SPLIT = re.compile(r"""'s|'t|'re|'ve|'m|'ll|'d| ?\w+| ?\d+| ?[^\s\w]+|\s+""")


def estimate_tokens(text: str) -> int:
    """
    Estimate token count for a string.

    Uses tiktoken cl100k_base when available; otherwise applies a regex-based
    heuristic that is within ~5%% accuracy of tiktoken for English text.
    """
    if not text:
        return 0

    if _HAS_TIKTOKEN and _ENCODER is not None:
        return len(_ENCODER.encode(text))

    # Heuristic: BPE-like token split
    tokens = _WORD_SPLIT.findall(text)
    # cl100k_base typically produces ~1.3x more tokens than naive word split
    return max(1, int(len(tokens) * 1.3))


def estimate_cost_usd(
    prompt_tokens: int,
    completion_tokens: int,
    model: str = "gpt-4o",
) -> float:
    """Estimate cost in USD based on model pricing per 1K tokens."""
    # Pricing: (input_per_1k, output_per_1k)
    pricing = {
        "gpt-4o": (0.0025, 0.0100),
        "gpt-4o-mini": (0.00015, 0.0006),
        "gpt-4-turbo": (0.01, 0.03),
        "gpt-3.5-turbo": (0.0005, 0.0015),
        "claude-3-5-sonnet": (0.003, 0.015),
        "claude-3-5-haiku": (0.0008, 0.004),
        "claude-3-opus": (0.015, 0.075),
        "llama-3-8b": (0.0001, 0.0001),
        "llama-3-70b": (0.0008, 0.0008),
        "gemini-1.5-pro": (0.00125, 0.005),
        "gemini-1.5-flash": (0.000075, 0.0003),
    }
    rates = pricing.get(model, (0.002, 0.005))
    return round(
        (prompt_tokens / 1000.0) * rates[0] + (completion_tokens / 1000.0) * rates[1],
        6,
    )
