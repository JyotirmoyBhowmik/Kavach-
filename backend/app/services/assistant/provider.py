"""Provider interface enforcing swappable enterprise endpoints with zero training on data."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class CostLatencyBudget:
    max_latency_ms: int = 8000
    max_tokens: int = 1200
    max_cost_usd: float = 0.05


@dataclass(frozen=True)
class ProviderResponse:
    text: str
    provider_name: str
    model_name: str
    tokens_used: int
    latency_ms: int
    estimated_cost_usd: float
    zero_data_training: bool = True


class AssistantProvider(Protocol):
    """Contract for any enterprise LLM endpoint (zero customer-data training required)."""

    name: str
    zero_data_training: bool

    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        tenant_id: str,
        budget: CostLatencyBudget,
    ) -> ProviderResponse: ...


class DeterministicLocalProvider:
    """Zero-egress deterministic provider for offline dev, unit tests, and CI eval suites."""

    name = "local-deterministic"
    model_name = "kavach-local-v1"
    zero_data_training = True

    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        tenant_id: str,
        budget: CostLatencyBudget,
    ) -> ProviderResponse:
        t0 = time.monotonic()
        tokens = min(budget.max_tokens, max(16, len(user_prompt.split()) + 24))
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return ProviderResponse(
            text=user_prompt,
            provider_name=self.name,
            model_name=self.model_name,
            tokens_used=tokens,
            latency_ms=elapsed_ms,
            estimated_cost_usd=0.0,
            zero_data_training=True,
        )
