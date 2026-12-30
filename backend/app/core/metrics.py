from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_UUID_RE = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_NUMERIC_SEG_RE = re.compile(r"/\d+(?=/|$)")
_MAX_LABEL_COMBINATIONS = 500

HTTP_DURATION_BUCKETS: tuple[float, ...] = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
INGEST_LAG_BUCKETS: tuple[float, ...] = (0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0)
MATCHING_DURATION_BUCKETS: tuple[float, ...] = (
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    15.0,
    30.0,
    60.0,
)


def normalize_route_label(path: str) -> str:
    """Collapse dynamic UUID and numeric segments so Prometheus label cardinality stays bounded."""
    clean = path.split("?", 1)[0].strip() or "/"
    clean = _UUID_RE.sub("/{id}", clean)
    clean = _NUMERIC_SEG_RE.sub("/{id}", clean)
    if len(clean) > 120:
        return "/other"
    return clean


def status_class(status_code: int) -> str:
    if 100 <= status_code < 600:
        return f"{status_code // 100}xx"
    return "unknown"


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels)
    return f"{{{inner}}}"


class _Counter:
    def __init__(self, name: str, help_text: str, label_names: tuple[str, ...]) -> None:
        self.name = name
        self.help_text = help_text
        self.label_names = label_names
        self._values: dict[tuple[str, ...], float] = defaultdict(float)

    def inc(self, amount: float = 1.0, **labels: str) -> None:
        key = tuple(str(labels.get(k, "unknown")) for k in self.label_names)
        if key not in self._values and len(self._values) >= _MAX_LABEL_COMBINATIONS:
            key = tuple("other" for _ in self.label_names)
        self._values[key] += float(amount)

    def render(self) -> list[str]:
        lines = [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} counter",
        ]
        for key in sorted(self._values):
            pairs = tuple(zip(self.label_names, key, strict=True))
            lines.append(f"{self.name}{_format_labels(pairs)} {self._values[key]}")
        return lines


class _Gauge:
    def __init__(self, name: str, help_text: str, label_names: tuple[str, ...]) -> None:
        self.name = name
        self.help_text = help_text
        self.label_names = label_names
        self._values: dict[tuple[str, ...], float] = {}

    def set(self, value: float, **labels: str) -> None:
        key = tuple(str(labels.get(k, "unknown")) for k in self.label_names)
        if key not in self._values and len(self._values) >= _MAX_LABEL_COMBINATIONS:
            return
        self._values[key] = float(value)

    def render(self) -> list[str]:
        lines = [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} gauge",
        ]
        for key in sorted(self._values):
            pairs = tuple(zip(self.label_names, key, strict=True))
            lines.append(f"{self.name}{_format_labels(pairs)} {self._values[key]}")
        return lines


class _Histogram:
    def __init__(
        self,
        name: str,
        help_text: str,
        label_names: tuple[str, ...],
        buckets: Sequence[float],
    ) -> None:
        self.name = name
        self.help_text = help_text
        self.label_names = label_names
        self.buckets = tuple(sorted(float(b) for b in buckets))
        self._bucket_counts: dict[tuple[str, ...], list[int]] = {}
        self._sums: dict[tuple[str, ...], float] = defaultdict(float)
        self._counts: dict[tuple[str, ...], int] = defaultdict(int)

    def observe(self, value: float, **labels: str) -> None:
        val = max(0.0, float(value))
        key = tuple(str(labels.get(k, "unknown")) for k in self.label_names)
        if key not in self._bucket_counts:
            if len(self._bucket_counts) >= _MAX_LABEL_COMBINATIONS:
                key = tuple("other" for _ in self.label_names)
            if key not in self._bucket_counts:
                self._bucket_counts[key] = [0] * len(self.buckets)
        counts = self._bucket_counts[key]
        for idx, bound in enumerate(self.buckets):
            if val <= bound:
                counts[idx] += 1
        self._sums[key] += val
        self._counts[key] += 1

    def render(self) -> list[str]:
        lines = [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} histogram",
        ]
        for key in sorted(self._counts):
            base_pairs = tuple(zip(self.label_names, key, strict=True))
            bucket_counts = self._bucket_counts[key]
            for bound, cnt in zip(self.buckets, bucket_counts, strict=True):
                lines.append(
                    f"{self.name}_bucket{_format_labels((*base_pairs, ('le', str(bound))))} {cnt}"
                )
            lines.append(
                f"{self.name}_bucket{_format_labels((*base_pairs, ('le', '+Inf')))} {self._counts[key]}"
            )
            lines.append(f"{self.name}_sum{_format_labels(base_pairs)} {self._sums[key]:.6f}")
            lines.append(f"{self.name}_count{_format_labels(base_pairs)} {self._counts[key]}")
        return lines


class MetricsRegistry:
    """Thread-safe, dependency-free Prometheus metrics registry for Kavach VMS."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.time()

        self.http_requests_total = _Counter(
            "kavach_http_requests_total",
            "Total HTTP requests handled by the Kavach API.",
            ("method", "route", "status_class"),
        )
        self.http_request_duration_seconds = _Histogram(
            "kavach_http_request_duration_seconds",
            "HTTP request latency in seconds.",
            ("method", "route"),
            HTTP_DURATION_BUCKETS,
        )
        self.ingest_events_total = _Counter(
            "kavach_ingest_events_total",
            "Agent and collector ingestion events processed.",
            ("kind", "outcome"),
        )
        self.ingest_lag_seconds = _Histogram(
            "kavach_ingest_lag_seconds",
            "Lag between client event timestamp and server ingestion completion in seconds.",
            ("kind",),
            INGEST_LAG_BUCKETS,
        )
        self.matching_runs_total = _Counter(
            "kavach_matching_runs_total",
            "Vulnerability matching engine runs executed.",
            ("trigger", "outcome"),
        )
        self.matching_duration_seconds = _Histogram(
            "kavach_matching_duration_seconds",
            "Vulnerability matching engine execution duration in seconds.",
            ("trigger",),
            MATCHING_DURATION_BUCKETS,
        )
        self.matching_findings_processed_total = _Counter(
            "kavach_matching_findings_processed_total",
            "Findings created, updated, resolved, or suppressed by the matching engine.",
            ("outcome",),
        )
        self.sync_runs_total = _Counter(
            "kavach_sync_runs_total",
            "Connector and KB advisory feed sync runs.",
            ("connector_type", "outcome"),
        )
        self.queue_depth = _Gauge(
            "kavach_queue_depth",
            "Pending background job queue depth.",
            ("queue",),
        )
        self.agents_total = _Gauge(
            "kavach_agents_total",
            "Total enrolled endpoint agents.",
            (),
        )
        self.agents_online = _Gauge(
            "kavach_agents_online",
            "Enrolled endpoint agents currently online.",
            (),
        )
        self.agents_offline = _Gauge(
            "kavach_agents_offline",
            "Enrolled endpoint agents currently offline.",
            (),
        )
        self.db_pool_size = _Gauge(
            "kavach_db_pool_size",
            "Configured SQLAlchemy connection pool size.",
            (),
        )
        self.db_pool_checked_out = _Gauge(
            "kavach_db_pool_checked_out",
            "Active SQLAlchemy connections currently checked out.",
            (),
        )
        self.tls_cert_expiry_seconds = _Gauge(
            "kavach_tls_cert_expiry_seconds",
            "Seconds until TLS or agent mTLS certificate expiry.",
            ("cert",),
        )
        self.process_uptime_seconds = _Gauge(
            "kavach_process_uptime_seconds",
            "Uptime of the Kavach API process in seconds.",
            (),
        )

    def record_http_request(
        self, *, method: str, route: str, status_code: int, duration_seconds: float
    ) -> None:
        safe_method = method.upper()[:10]
        safe_route = normalize_route_label(route)
        sc = status_class(status_code)
        with self._lock:
            self.http_requests_total.inc(method=safe_method, route=safe_route, status_class=sc)
            self.http_request_duration_seconds.observe(
                duration_seconds, method=safe_method, route=safe_route
            )

    def record_ingest_event(
        self, *, kind: str, outcome: str, lag_seconds: float | None = None
    ) -> None:
        with self._lock:
            self.ingest_events_total.inc(kind=kind, outcome=outcome)
            if lag_seconds is not None:
                self.ingest_lag_seconds.observe(lag_seconds, kind=kind)

    def record_matching_run(
        self,
        *,
        trigger: str,
        outcome: str,
        duration_seconds: float,
        findings_by_outcome: Mapping[str, int] | None = None,
    ) -> None:
        with self._lock:
            self.matching_runs_total.inc(trigger=trigger, outcome=outcome)
            self.matching_duration_seconds.observe(duration_seconds, trigger=trigger)
            if findings_by_outcome:
                for fout, count in findings_by_outcome.items():
                    if count > 0:
                        self.matching_findings_processed_total.inc(count, outcome=fout)

    def record_sync_run(self, *, connector_type: str, outcome: str) -> None:
        with self._lock:
            self.sync_runs_total.inc(connector_type=connector_type, outcome=outcome)

    def set_queue_depth(self, queue: str, depth: int) -> None:
        with self._lock:
            self.queue_depth.set(max(0, int(depth)), queue=queue)

    def set_agent_counts(self, *, total: int, online: int, offline: int) -> None:
        with self._lock:
            self.agents_total.set(max(0, int(total)))
            self.agents_online.set(max(0, int(online)))
            self.agents_offline.set(max(0, int(offline)))

    def set_db_pool_stats(self, *, size: int, checked_out: int) -> None:
        with self._lock:
            self.db_pool_size.set(max(0, int(size)))
            self.db_pool_checked_out.set(max(0, int(checked_out)))

    def set_cert_expiry_seconds(self, cert_label: str, seconds_remaining: float) -> None:
        with self._lock:
            self.tls_cert_expiry_seconds.set(float(seconds_remaining), cert=cert_label)

    def update_from_sqlalchemy_engine(self, engine: Any) -> None:
        """Safely inspect SQLAlchemy pool utilization if supported by the active pool class."""
        try:
            sync_engine = getattr(engine, "sync_engine", engine)
            pool = getattr(sync_engine, "pool", None)
            if pool is None:
                return
            size_fn = getattr(pool, "size", None)
            checked_out_fn = getattr(pool, "checkedout", None)
            if callable(size_fn) and callable(checked_out_fn):
                self.set_db_pool_stats(size=int(size_fn()), checked_out=int(checked_out_fn()))
        except Exception:
            return

    def render_prometheus(self) -> str:
        with self._lock:
            self.process_uptime_seconds.set(max(0.0, time.time() - self._started_at))
            collectors = (
                self.process_uptime_seconds,
                self.http_requests_total,
                self.http_request_duration_seconds,
                self.ingest_events_total,
                self.ingest_lag_seconds,
                self.matching_runs_total,
                self.matching_duration_seconds,
                self.matching_findings_processed_total,
                self.sync_runs_total,
                self.queue_depth,
                self.agents_total,
                self.agents_online,
                self.agents_offline,
                self.db_pool_size,
                self.db_pool_checked_out,
                self.tls_cert_expiry_seconds,
            )
            lines: list[str] = []
            for collector in collectors:
                lines.extend(collector.render())
            return "\n".join(lines) + "\n"

    def reset(self) -> None:
        """Clear all recorded metrics (used by unit tests)."""
        self.__init__()  # type: ignore[misc]


metrics_registry = MetricsRegistry()
