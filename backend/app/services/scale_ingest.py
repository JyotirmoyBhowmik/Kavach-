"""Queue-based scale ingest: sharding, idempotency, backpressure & per-tenant fairness."""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass
from typing import Any


def assign_tenant_shard(tenant_id: str, *, num_shards: int = 16) -> int:
    """Deterministically shard a tenant across ingest/matching worker partitions."""
    if num_shards < 1:
        raise ValueError("num_shards must be >= 1")
    digest = hashlib.sha256(tenant_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], byteorder="big") % num_shards


def make_idempotency_key(tenant_id: str, source: str, sequence_or_hash: str) -> str:
    raw = f"{tenant_id}:{source}:{sequence_or_hash}".encode()
    return hashlib.sha256(raw).hexdigest()


def check_backpressure(
    *,
    queue_depth: int,
    max_queue_depth: int = 50_000,
) -> tuple[bool, str | None]:
    """Signal HTTP 429 Retry-After backpressure when ingest queue exceeds safe bound."""
    if queue_depth >= max_queue_depth:
        return False, f"Ingest queue depth {queue_depth} reached cap {max_queue_depth}."
    return True, None


@dataclass
class FairTenantScheduler:
    """Round-robin scheduler ensuring one noisy tenant cannot starve others."""

    max_items_per_turn: int = 10
    max_total_per_cycle: int = 100

    def drain(self, queues: dict[str, deque[Any]]) -> list[tuple[str, Any]]:
        """Pull bounded work fairly across active tenant queues."""
        output: list[tuple[str, Any]] = []
        active_tenants = [tid for tid, q in sorted(queues.items()) if q]
        while active_tenants and len(output) < self.max_total_per_cycle:
            next_active: list[str] = []
            for tid in active_tenants:
                if len(output) >= self.max_total_per_cycle:
                    break
                q = queues[tid]
                taken = 0
                while (
                    q
                    and taken < self.max_items_per_turn
                    and (len(output) < self.max_total_per_cycle)
                ):
                    output.append((tid, q.popleft()))
                    taken += 1
                if q:
                    next_active.append(tid)
            active_tenants = next_active
        return output
