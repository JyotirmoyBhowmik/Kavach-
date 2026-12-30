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


class EnterpriseOpenAICompatProvider:
    """Zero-data-training OpenAI-compatible adapter (Azure OpenAI / vLLM / Vertex proxy)."""

    name = "enterprise-openai-compat"
    zero_data_training = True

    def __init__(
        self,
        *,
        endpoint_url: str,
        api_key: str,
        model_name: str,
        has_zero_training_dpa: bool = True,
        cost_per_1k_tokens_usd: float = 0.002,
    ) -> None:
        if not has_zero_training_dpa:
            raise ValueError("Enterprise LLM requires a signed zero-data-training DPA.")
        if not endpoint_url.startswith("https://"):
            raise ValueError("Enterprise LLM endpoint must use HTTPS.")
        self.endpoint_url = endpoint_url
        self.api_key = api_key
        self.model_name = model_name
        self.cost_per_1k_tokens_usd = cost_per_1k_tokens_usd

    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        tenant_id: str,
        budget: CostLatencyBudget,
    ) -> ProviderResponse:
        import json
        import urllib.request

        t0 = time.monotonic()
        body = json.dumps(
            {
                "model": self.model_name,
                "max_tokens": budget.max_tokens,
                "user": f"tenant:{tenant_id}",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310
            self.endpoint_url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
        )
        timeout_s = max(1.0, budget.max_latency_ms / 1000.0)
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            parsed = json.loads(resp.read().decode("utf-8"))
        text = str(parsed["choices"][0]["message"]["content"])
        tokens = int((parsed.get("usage") or {}).get("total_tokens", 0))
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        cost = round((tokens / 1000.0) * self.cost_per_1k_tokens_usd, 6)
        return ProviderResponse(
            text=text,
            provider_name=self.name,
            model_name=self.model_name,
            tokens_used=tokens,
            latency_ms=elapsed_ms,
            estimated_cost_usd=cost,
            zero_data_training=True,
        )
