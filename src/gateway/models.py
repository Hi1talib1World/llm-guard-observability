"""
Pydantic request/response models for the LLM Guard Gateway.

Provides strict validation for all API payloads, replacing raw dict parsing.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    role: str = Field(..., pattern=r"^(system|user|assistant|tool|function)$")
    content: str = Field(..., min_length=1, max_length=100_000)
    name: str | None = None


class ChatCompletionRequest(BaseModel):
    model: str = Field(default="gpt-4o", max_length=64)
    messages: list[ChatMessage] = Field(..., min_length=1, max_length=256)
    temperature: float = Field(default=1.0, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1, le=128_000)
    stream: bool = False
    context: str | None = None
    # Internal test flag — not forwarded to LLM
    induce_failure: bool = False


class ChatChoice(BaseModel):
    index: int = 0
    message: ChatMessage
    finish_reason: str = "stop"


class UsageInfo(BaseModel):
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class ChatCompletionResponse(BaseModel):
    id: str
    object: str = "chat.completion"
    choices: list[ChatChoice]
    provider_used: str = "openai"
    guardrail_ingress_ms: float = 0.0
    guardrail_egress_ms: float = 0.0
    total_latency_ms: float = 0.0
    usage: UsageInfo | None = None


class ErrorResponse(BaseModel):
    error: str
    details: str | None = None
    trace_id: str | None = None


class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "1.1.0"
    checks: dict[str, str] = {}
