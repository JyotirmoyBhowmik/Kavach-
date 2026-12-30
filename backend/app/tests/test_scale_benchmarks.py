"""Scale pipeline unit tests: sharding, idempotency, backpressure & noisy-neighbor fairness."""

from __future__ import annotations

from collections import deque

from app.services.scale_ingest import (
    FairTenantScheduler,
    assign_tenant_shard,
    check_backpressure,
    make_idempotency_key,
)


def test_sharding_idempotency_and_backpressure() -> None:
    s1 = assign_tenant_shard("tenant-a", num_shards=16)
    s2 = assign_tenant_shard("tenant-a", num_shards=16)
    assert s1 == s2 and 0 <= s1 < 16

    k1 = make_idempotency_key("t-1", "agent", "seq-42")
    k2 = make_idempotency_key("t-1", "agent", "seq-42")
    k3 = make_idempotency_key("t-1", "agent", "seq-43")
    assert k1 == k2 and k1 != k3

    ok, _ = check_backpressure(queue_depth=100, max_queue_depth=50_000)
    assert ok is True
    blocked, msg = check_backpressure(queue_depth=50_000, max_queue_depth=50_000)
    assert blocked is False and msg is not None


def test_fair_scheduler_prevents_noisy_tenant_starvation() -> None:
    queues = {
        "noisy": deque(f"n-{i}" for i in range(100)),
        "small": deque(["s-0", "s-1"]),
    }
    sched = FairTenantScheduler(max_items_per_turn=5, max_total_per_cycle=20)
    batch = sched.drain(queues)
    assert len(batch) == 20
    small_items = [item for tid, item in batch if tid == "small"]
    assert small_items == ["s-0", "s-1"]
