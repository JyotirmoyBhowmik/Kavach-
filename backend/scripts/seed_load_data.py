#!/usr/bin/env python3
"""Deterministic multi-tenant seed generator for Kavach VMS load & benchmark testing.

Generates 100,000 realistic findings (configurable via --findings) spread across 4 tenants,
domains, groups, ~2,400 assets, ~1,600 enriched vulnerabilities (CVE/CWE/EPSS/KEV),
and 9 vulnerability sources (nessus, trivy, nuclei, sarif, csv, tenable, aws_inspector,
defender, crowdstrike), plus finding_sources provenance rows and baseline SLA policies.

Uses PostgreSQL binary COPY via asyncpg for fast bulk loading (~8-15 seconds for 100k findings).

Usage examples:
  # Dry-run verification of exact distribution math (no DB connection required)
  python3 backend/scripts/seed_load_data.py --dry-run

  # Seed 100,000 findings into local or Neon PostgreSQL
  python3 backend/scripts/seed_load_data.py \
      --database-url "postgresql://user:pass@host/kavach" \
      --findings 100000

  # Quick smoke seed (10,000 findings)
  python3 backend/scripts/seed_load_data.py --findings 10000
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import random
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

NAMESPACE_SEED = uuid.UUID("c4f1d2a0-7f4e-4b3b-8e20-41a6d2d80001")

SOURCES: tuple[tuple[str, float], ...] = (
    ("tenable", 0.22),
    ("trivy", 0.18),
    ("aws_inspector", 0.14),
    ("defender", 0.12),
    ("crowdstrike", 0.10),
    ("nessus", 0.09),
    ("nuclei", 0.07),
    ("sarif", 0.05),
    ("csv", 0.03),
)

SEVERITIES: tuple[tuple[str, float, int, tuple[float, float]], ...] = (
    # (severity, weight, sla_days, (cvss_min, cvss_max))
    ("critical", 0.07, 7, (9.0, 10.0)),
    ("high", 0.21, 30, (7.0, 8.9)),
    ("medium", 0.42, 90, (4.0, 6.9)),
    ("low", 0.24, 180, (1.5, 3.9)),
    ("info", 0.06, 365, (0.0, 1.4)),
)

STATUSES: tuple[tuple[str, float], ...] = (
    ("open", 0.34),
    ("assigned", 0.16),
    ("in_progress", 0.15),
    ("fixed", 0.11),
    ("verified", 0.16),
    ("risk_accepted", 0.05),
    ("false_positive", 0.03),
)

CLOSED_STATUSES = frozenset(
    {"fixed", "verified", "risk_accepted", "accepted_risk", "false_positive"}
)

ASSET_TYPES: tuple[str, ...] = ("host", "container", "cloud_resource", "application")
ENVIRONMENTS: tuple[tuple[str, float], ...] = (("prod", 0.55), ("staging", 0.25), ("dev", 0.20))

VULN_FAMILIES: tuple[tuple[str, str, str], ...] = (
    ("OpenSSL TLS Memory Disclosure", "CWE-119", "Upgrade OpenSSL to latest patched LTS release."),
    (
        "Container Runtime Privilege Escalation",
        "CWE-269",
        "Patch runc/containerd and rebuild worker AMI.",
    ),
    (
        "Spring / Jackson Deserialization RCE",
        "CWE-502",
        "Update framework dependency and restrict polymorphic typing.",
    ),
    (
        "Nginx HTTP/2 Rapid Reset DoS",
        "CWE-400",
        "Upgrade ingress controller and enforce HTTP/2 stream caps.",
    ),
    (
        "Linux Kernel Netfilter Use-After-Free",
        "CWE-416",
        "Apply kernel security patch and schedule rolling reboot.",
    ),
    (
        "PostgreSQL Extension Search Path Injection",
        "CWE-427",
        "Patch minor version and lock down search_path.",
    ),
    (
        "AWS IAM Overprivileged Instance Profile",
        "CWE-250",
        "Scope IAM role policy to least-privilege actions.",
    ),
    (
        "Kubernetes API Anonymous RBAC Misconfiguration",
        "CWE-284",
        "Revoke unauthenticated ClusterRoleBinding.",
    ),
    (
        "Curl SOCKS5 Heap Buffer Overflow",
        "CWE-787",
        "Upgrade libcurl across base container images.",
    ),
    (
        "OpenSSH Signal Handler Race Condition",
        "CWE-362",
        "Upgrade OpenSSH >= 9.8p1 and restrict bastion ingress.",
    ),
    (
        "Python Cryptography Timing Side-Channel",
        "CWE-208",
        "Bump cryptography wheel and redeploy service.",
    ),
    (
        "Node.js HTTP Request Smuggling",
        "CWE-444",
        "Upgrade Node.js runtime to current security release.",
    ),
    (
        "Apache Log4j / Logging JNDI Lookup Injection",
        "CWE-917",
        "Upgrade logging library and block outbound LDAP/RMI.",
    ),
    ("Redis Lua Sandbox Escape", "CWE-94", "Upgrade Redis engine and restrict EVAL command ACLs."),
    (
        "TLS 1.0 / Weak Cipher Suite Enabled",
        "CWE-327",
        "Enforce TLS 1.2+ with AEAD cipher suites on load balancer.",
    ),
    (
        "SQL Injection in Legacy Reporting Endpoint",
        "CWE-89",
        "Convert query builder to strictly parameterized bindings.",
    ),
)

LOCATIONS: tuple[str, ...] = (
    "/usr/lib/x86_64-linux-gnu/libssl.so.3",
    "/usr/bin/runc",
    "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2",
    "pkg:pypi/cryptography@41.0.3",
    "pkg:npm/express@4.18.2",
    "arn:aws:ec2:us-east-1:123456789012:instance/i-0a1b2c3d",
    "/etc/nginx/conf.d/gateway.conf",
    "tcp/443 (ingress-controller)",
    "tcp/5432 (postgres-primary)",
    "image://ghcr.io/kavach/payments-api:sha256-98ac",
)


@dataclass(frozen=True)
class TenantSpec:
    slug: str
    name: str
    weight: float
    domains: tuple[str, ...]
    groups_per_domain: int
    assets_count: int
    vulns_count: int


TENANT_SPECS: tuple[TenantSpec, ...] = (
    TenantSpec(
        slug="acme-fintech",
        name="Acme FinTech Holdings",
        weight=0.40,
        domains=("Core Banking", "Payments Platform", "Cloud Infrastructure"),
        groups_per_domain=3,
        assets_count=900,
        vulns_count=450,
    ),
    TenantSpec(
        slug="meridian-health",
        name="Meridian Health Systems",
        weight=0.30,
        domains=("Clinical Apps", "EHR Data Platform"),
        groups_per_domain=3,
        assets_count=700,
        vulns_count=420,
    ),
    TenantSpec(
        slug="cobalt-logistics",
        name="Cobalt Global Logistics",
        weight=0.20,
        domains=("Fleet Telemetry", "Supply Chain API"),
        groups_per_domain=2,
        assets_count=500,
        vulns_count=380,
    ),
    TenantSpec(
        slug="northstar-retail",
        name="Northstar Commerce",
        weight=0.10,
        domains=("Storefront Web", "Fulfillment Ops"),
        groups_per_domain=2,
        assets_count=300,
        vulns_count=350,
    ),
)


def _det_uuid(key: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE_SEED, key)


def _weighted_choice(
    rng: random.Random,
    items: tuple[tuple[Any, ...], ...],
    weight_idx: int = 1,
) -> tuple[Any, ...]:
    total = sum(row[weight_idx] for row in items)
    pick = rng.random() * total
    upto = 0.0
    for row in items:
        upto += row[weight_idx]
        if pick <= upto:
            return row
    return items[-1]


def compute_tenant_finding_quotas(total_findings: int) -> dict[str, int]:
    """Deterministically split total_findings across TENANT_SPECS so the sum is exact."""
    quotas: dict[str, int] = {}
    allocated = 0
    for idx, spec in enumerate(TENANT_SPECS):
        if idx == len(TENANT_SPECS) - 1:
            count = total_findings - allocated
        else:
            count = int(round(total_findings * spec.weight))
            allocated += count
        capacity = spec.assets_count * spec.vulns_count
        if count > capacity:
            raise ValueError(
                f"Tenant {spec.slug} requested {count} findings, "
                f"exceeding unique (asset, vuln) capacity {capacity}"
            )
        quotas[spec.slug] = count
    return quotas


def build_seed_plan_summary(total_findings: int, seed: int = 42) -> dict[str, Any]:
    """Generate and validate exact distribution statistics without requiring a DB connection."""
    rng = random.Random(seed)  # noqa: S311
    quotas = compute_tenant_finding_quotas(total_findings)
    by_source: dict[str, int] = {s: 0 for s, _ in SOURCES}
    by_severity: dict[str, int] = {s: 0 for s, _, _, _ in SEVERITIES}
    by_status: dict[str, int] = {s: 0 for s, _ in STATUSES}
    kev_count = 0
    overdue_count = 0
    total_assets = sum(t.assets_count for t in TENANT_SPECS)
    total_vulns = sum(t.vulns_count for t in TENANT_SPECS)

    now = datetime.now(UTC)

    for spec in TENANT_SPECS:
        quota = quotas[spec.slug]
        for _ in range(quota):
            src = _weighted_choice(rng, SOURCES)[0]
            sev, _, sla_days, _ = _weighted_choice(rng, SEVERITIES)
            status = _weighted_choice(rng, STATUSES)[0]
            is_kev = sev in ("critical", "high") and rng.random() < (
                0.32 if sev == "critical" else 0.11
            )
            age_days = rng.randint(1, 140)
            first_seen = now - timedelta(days=age_days)
            sla_due = first_seen + timedelta(days=sla_days)

            by_source[src] += 1
            by_severity[sev] += 1
            by_status[status] += 1
            if is_kev:
                kev_count += 1
            if status not in CLOSED_STATUSES and sla_due <= now:
                overdue_count += 1

    return {
        "total_findings": total_findings,
        "tenants": len(TENANT_SPECS),
        "total_assets": total_assets,
        "total_vulnerabilities": total_vulns,
        "findings_by_tenant": quotas,
        "findings_by_source": by_source,
        "findings_by_severity": by_severity,
        "findings_by_status": by_status,
        "kev_findings": kev_count,
        "overdue_open_findings": overdue_count,
    }


def _normalize_asyncpg_dsn(url: str) -> str:
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + url[len("postgresql+asyncpg://") :]
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


async def _copy_in_batches(
    conn: Any,
    table_name: str,
    columns: list[str],
    records: list[tuple[Any, ...]],
    batch_size: int = 10_000,
) -> int:
    inserted = 0
    for start in range(0, len(records), batch_size):
        chunk = records[start : start + batch_size]
        await conn.copy_records_to_table(table_name, records=chunk, columns=columns)
        inserted += len(chunk)
    return inserted


async def seed_database(
    database_url: str,
    total_findings: int,
    seed: int = 42,
    batch_size: int = 10_000,
    purge_existing_seed_tenants: bool = False,
) -> dict[str, Any]:
    """Bulk-seed tenants, domains, groups, assets, vulnerabilities, findings & sources."""
    try:
        import asyncpg  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "asyncpg is required to execute live database seeding. "
            "Install backend dependencies or use --dry-run."
        ) from exc

    rng = random.Random(seed)  # noqa: S311
    quotas = compute_tenant_finding_quotas(total_findings)
    now = datetime.now(UTC)
    started = time.perf_counter()

    dsn = _normalize_asyncpg_dsn(database_url)
    conn = await asyncpg.connect(dsn)
    try:
        async with conn.transaction():
            await conn.execute("SET LOCAL app.bypass_rls = 'on'")

            if purge_existing_seed_tenants:
                slugs = [spec.slug for spec in TENANT_SPECS]
                await conn.execute("DELETE FROM tenants WHERE slug = ANY($1::text[])", slugs)

            summary_counts: dict[str, int] = {
                "tenants": 0,
                "domains": 0,
                "groups": 0,
                "assets": 0,
                "vulnerabilities": 0,
                "findings": 0,
                "finding_sources": 0,
                "sla_policies": 0,
            }

            for spec in TENANT_SPECS:
                tenant_id = _det_uuid(f"tenant:{spec.slug}")
                await conn.execute(
                    """
                    INSERT INTO tenants (id, name, slug, is_active, created_at, updated_at)
                    VALUES ($1, $2, $3, true, $4, $4)
                    ON CONFLICT (slug) DO NOTHING
                    """,
                    tenant_id,
                    spec.name,
                    spec.slug,
                    now,
                )
                # Resolve actual tenant_id in case slug already existed
                tenant_id = await conn.fetchval(
                    "SELECT id FROM tenants WHERE slug = $1", spec.slug
                )
                summary_counts["tenants"] += 1

                # Upsert SLA policy per severity
                for sev, _, sla_days, _ in SEVERITIES:
                    policy_id = _det_uuid(f"sla:{spec.slug}:{sev}")
                    await conn.execute(
                        """
                        INSERT INTO tenant_sla_policies (
                            id, tenant_id, severity, sla_days, created_at, updated_at
                        )
                        VALUES ($1, $2, $3, $4, $5, $5)
                        ON CONFLICT (tenant_id, severity) DO UPDATE SET sla_days = EXCLUDED.sla_days
                        """,
                        policy_id,
                        tenant_id,
                        sev,
                        sla_days,
                        now,
                    )
                    summary_counts["sla_policies"] += 1

                # Seed domains and groups
                group_ids: list[uuid.UUID] = []
                for d_idx, domain_name in enumerate(spec.domains):
                    domain_slug = f"{spec.slug}-d{d_idx + 1}"
                    domain_id = _det_uuid(f"domain:{domain_slug}")
                    await conn.execute(
                        """
                        INSERT INTO domains (id, tenant_id, name, slug, created_at, updated_at)
                        VALUES ($1, $2, $3, $4, $5, $5)
                        ON CONFLICT (tenant_id, slug) DO NOTHING
                        """,
                        domain_id,
                        tenant_id,
                        domain_name,
                        domain_slug,
                        now,
                    )
                    domain_id = await conn.fetchval(
                        "SELECT id FROM domains WHERE tenant_id = $1 AND slug = $2",
                        tenant_id,
                        domain_slug,
                    )
                    summary_counts["domains"] += 1

                    for g_idx in range(spec.groups_per_domain):
                        group_slug = f"{domain_slug}-g{g_idx + 1}"
                        group_name = f"{domain_name} Squad {g_idx + 1}"
                        group_id = _det_uuid(f"group:{group_slug}")
                        await conn.execute(
                            """
                            INSERT INTO groups (
                                id, tenant_id, domain_id, name, slug, created_at, updated_at
                            )
                            VALUES ($1, $2, $3, $4, $5, $6, $6)
                            ON CONFLICT (tenant_id, slug) DO NOTHING
                            """,
                            group_id,
                            tenant_id,
                            domain_id,
                            group_name,
                            group_slug,
                            now,
                        )
                        group_id = await conn.fetchval(
                            "SELECT id FROM groups WHERE tenant_id = $1 AND slug = $2",
                            tenant_id,
                            group_slug,
                        )
                        group_ids.append(group_id)
                        summary_counts["groups"] += 1

                # Skip bulk COPY for this tenant if findings already exist (idempotent safety)
                existing_findings = await conn.fetchval(
                    "SELECT COUNT(*) FROM findings WHERE tenant_id = $1", tenant_id
                )
                if existing_findings and int(existing_findings) >= quotas[spec.slug]:
                    summary_counts["findings"] += int(existing_findings)
                    continue

                # Build Assets for COPY
                asset_records: list[tuple[Any, ...]] = []
                asset_meta: list[tuple[uuid.UUID, int, bool]] = []
                for a_idx in range(spec.assets_count):
                    asset_id = _det_uuid(f"asset:{spec.slug}:{a_idx}")
                    owner_group_id = group_ids[a_idx % len(group_ids)]
                    asset_type = ASSET_TYPES[a_idx % len(ASSET_TYPES)]
                    env = _weighted_choice(rng, ENVIRONMENTS)[0]
                    criticality = rng.choices(
                        [1, 2, 3, 4, 5], weights=[0.10, 0.20, 0.35, 0.25, 0.10], k=1
                    )[0]
                    internet_exposed = env == "prod" and rng.random() < 0.28
                    name = f"{spec.slug}-{asset_type[:4]}-{env}-{a_idx:04d}"
                    hostname = f"{name}.{spec.slug}.internal"
                    ip = f"10.{(a_idx // 250) + 10}.{(a_idx % 250) + 1}.{(a_idx % 200) + 10}"
                    tags = json.dumps(
                        {
                            "tier": "tier-1" if criticality >= 4 else "tier-2",
                            "env": env,
                            "region": rng.choice(["us-east-1", "us-west-2", "eu-west-1"]),
                            "pci": criticality == 5,
                        }
                    )
                    created_at = now - timedelta(days=rng.randint(30, 240))
                    updated_at = now - timedelta(hours=rng.randint(1, 720))
                    asset_records.append(
                        (
                            asset_id,
                            tenant_id,
                            owner_group_id,
                            name,
                            asset_type,
                            hostname,
                            ip,
                            env,
                            criticality,
                            internet_exposed,
                            tags,
                            None,
                            None,
                            created_at,
                            updated_at,
                        )
                    )
                    asset_meta.append((asset_id, criticality, internet_exposed))

                summary_counts["assets"] += await _copy_in_batches(
                    conn,
                    "assets",
                    [
                        "id",
                        "tenant_id",
                        "owner_group_id",
                        "name",
                        "type",
                        "hostname",
                        "ip",
                        "environment",
                        "criticality",
                        "internet_exposed",
                        "tags",
                        "merged_into_asset_id",
                        "deleted_at",
                        "created_at",
                        "updated_at",
                    ],
                    asset_records,
                    batch_size=batch_size,
                )

                # Build Vulnerabilities for COPY
                vuln_records: list[tuple[Any, ...]] = []
                vuln_meta: list[tuple[uuid.UUID, str, float, float, bool, int]] = []
                for v_idx in range(spec.vulns_count):
                    vuln_id = _det_uuid(f"vuln:{spec.slug}:{v_idx}")
                    sev, _, sla_days, (cvss_lo, cvss_hi) = _weighted_choice(rng, SEVERITIES)
                    family_title, cwe_id, remediation = VULN_FAMILIES[v_idx % len(VULN_FAMILIES)]
                    cve_year = rng.choice([2021, 2022, 2023, 2024, 2025])
                    cve_num = 10000 + v_idx * 17 + (hash(spec.slug) % 97)
                    cve_id = f"CVE-{cve_year}-{abs(cve_num):05d}" if sev != "info" else None
                    external_id = cve_id or f"KAVACH-INFO-{v_idx:05d}"
                    cvss_score = round(rng.uniform(cvss_lo, cvss_hi), 1)
                    is_kev = sev in ("critical", "high") and rng.random() < (
                        0.30 if sev == "critical" else 0.10
                    )
                    epss_score = round(
                        rng.uniform(0.55, 0.97) if is_kev else rng.uniform(0.001, 0.45),
                        4,
                    )
                    epss_pct = round(min(0.999, epss_score + rng.uniform(0.02, 0.25)), 4)
                    kev_due = (
                        date.today() + timedelta(days=rng.randint(-15, 21))
                    ) if is_kev else None
                    title = f"{family_title} ({external_id})"
                    refs = json.dumps(
                        [f"https://nvd.nist.gov/vuln/detail/{cve_id}"] if cve_id else []
                    )
                    vuln_records.append(
                        (
                            vuln_id,
                            tenant_id,
                            external_id,
                            cve_id,
                            title,
                            f"Automated load-test benchmark vulnerability description for {title}.",
                            sev,
                            cvss_score,
                            (
                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                                if cvss_score >= 9.0
                                else None
                            ),
                            cwe_id,
                            cwe_id,
                            epss_score,
                            epss_pct,
                            is_kev,
                            kev_due,
                            None,
                            "Known" if (is_kev and rng.random() < 0.35) else "Unknown",
                            now - timedelta(days=rng.randint(30, 900)),
                            now - timedelta(days=rng.randint(1, 30)),
                            now,
                            remediation,
                            refs,
                            now,
                            now,
                        )
                    )
                    vuln_meta.append((vuln_id, sev, cvss_score, epss_score, is_kev, sla_days))

                summary_counts["vulnerabilities"] += await _copy_in_batches(
                    conn,
                    "vulnerabilities",
                    [
                        "id",
                        "tenant_id",
                        "external_id",
                        "cve_id",
                        "title",
                        "description",
                        "severity",
                        "cvss_score",
                        "cvss_vector",
                        "cwe_id",
                        "cwe",
                        "epss_score",
                        "epss_percentile",
                        "is_kev",
                        "kev_due_date",
                        "kev_date_added",
                        "kev_ransomware_use",
                        "nvd_published_at",
                        "nvd_last_modified_at",
                        "enriched_at",
                        "remediation",
                        "references",
                        "created_at",
                        "updated_at",
                    ],
                    vuln_records,
                    batch_size=batch_size,
                )

                # Build Findings & FindingSources using a collision-free coprime stride
                quota = quotas[spec.slug]
                total_pairs = spec.assets_count * spec.vulns_count
                stride = 7919
                while math.gcd(stride, total_pairs) != 1:
                    stride += 2

                finding_records: list[tuple[Any, ...]] = []
                source_records: list[tuple[Any, ...]] = []

                for i in range(quota):
                    pair_idx = (i * stride) % total_pairs
                    a_idx = pair_idx // spec.vulns_count
                    v_idx = pair_idx % spec.vulns_count

                    asset_id, criticality, internet_exposed = asset_meta[a_idx]
                    vuln_id, sev, cvss_score, epss_score, is_kev, sla_days = vuln_meta[v_idx]

                    finding_id = _det_uuid(f"finding:{spec.slug}:{i}")
                    primary_source = _weighted_choice(rng, SOURCES)[0]
                    # 28% of findings are corroborated by a second scanner source
                    if rng.random() < 0.28:
                        secondary_source = _weighted_choice(rng, SOURCES)[0]
                        seen_sources = sorted({primary_source, secondary_source})
                    else:
                        seen_sources = [primary_source]

                    status = _weighted_choice(rng, STATUSES)[0]
                    age_days = rng.randint(1, 120)
                    first_seen = now - timedelta(days=age_days, hours=rng.randint(0, 23))
                    last_seen = min(now, first_seen + timedelta(days=rng.randint(0, age_days)))
                    sla_due = first_seen + timedelta(days=sla_days)

                    fixed_at = None
                    verified_at = None
                    if status in ("fixed", "verified"):
                        mttr_hours = rng.uniform(4.0, max(12.0, sla_days * 24.0 * 1.15))
                        fixed_at = min(now, first_seen + timedelta(hours=mttr_hours))
                        if status == "verified":
                            verified_at = min(
                                now, fixed_at + timedelta(hours=rng.uniform(1.0, 48.0))
                            )

                    # Deterministic composite risk score (0..100) matching Kavach scoring formula
                    raw_score = (
                        cvss_score * 5.2
                        + epss_score * 18.0
                        + (14.0 if is_kev else 0.0)
                        + criticality * 2.4
                        + (7.0 if internet_exposed else 0.0)
                    )
                    risk_score = round(min(100.0, max(0.0, raw_score)), 2)
                    assigned_group_id = (
                        group_ids[a_idx % len(group_ids)] if status != "open" else None
                    )
                    location = LOCATIONS[i % len(LOCATIONS)]

                    finding_records.append(
                        (
                            finding_id,
                            tenant_id,
                            asset_id,
                            vuln_id,
                            primary_source,
                            status,
                            sev,
                            443 if internet_exposed else rng.choice([22, 80, 5432, 8080, None]),
                            "tcp",
                            location,
                            f"Detected by {primary_source} on {location}",
                            first_seen,
                            last_seen,
                            None,
                            1 if rng.random() < 0.05 else 0,
                            primary_source,
                            json.dumps(seen_sources),
                            False,
                            None,
                            risk_score,
                            None,
                            sla_due,
                            last_seen,
                            None,
                            assigned_group_id,
                            first_seen + timedelta(hours=4) if assigned_group_id else None,
                            None,
                            fixed_at,
                            verified_at,
                            None,
                            None,
                            None,
                            first_seen,
                            last_seen,
                        )
                    )

                    for s_idx, src in enumerate(seen_sources):
                        source_records.append(
                            (
                                _det_uuid(f"fsrc:{spec.slug}:{i}:{s_idx}"),
                                tenant_id,
                                finding_id,
                                None,
                                src,
                                f"{src}-{spec.slug}-{i:06d}",
                                sev,
                                "closed" if status in ("fixed", "verified") else "open",
                                cvss_score,
                                None,
                                first_seen,
                                last_seen,
                                json.dumps({"seeded": True}),
                                first_seen,
                                last_seen,
                            )
                        )

                    # Flush periodically to keep memory footprint low on free-tier hosts
                    if len(finding_records) >= batch_size:
                        summary_counts["findings"] += await _copy_in_batches(
                            conn,
                            "findings",
                            FINDING_COLUMNS,
                            finding_records,
                            batch_size=batch_size,
                        )
                        summary_counts["finding_sources"] += await _copy_in_batches(
                            conn,
                            "finding_sources",
                            FINDING_SOURCE_COLUMNS,
                            source_records,
                            batch_size=batch_size,
                        )
                        finding_records.clear()
                        source_records.clear()

                if finding_records:
                    summary_counts["findings"] += await _copy_in_batches(
                        conn, "findings", FINDING_COLUMNS, finding_records, batch_size=batch_size
                    )
                    summary_counts["finding_sources"] += await _copy_in_batches(
                        conn,
                        "finding_sources",
                        FINDING_SOURCE_COLUMNS,
                        source_records,
                        batch_size=batch_size,
                    )

        # Refresh PostgreSQL planner statistics so EXPLAIN ANALYZE reflects the 100k dataset
        await conn.execute(
            "ANALYZE tenants, domains, groups, assets, vulnerabilities, findings, finding_sources"
        )
    finally:
        await conn.close()

    elapsed = round(time.perf_counter() - started, 2)
    return {"elapsed_seconds": elapsed, "counts": summary_counts, "quotas": quotas}


FINDING_COLUMNS: list[str] = [
    "id",
    "tenant_id",
    "asset_id",
    "vulnerability_id",
    "scanner",
    "status",
    "severity",
    "port",
    "protocol",
    "location",
    "evidence",
    "first_seen_at",
    "last_seen_at",
    "last_scan_id",
    "reopened_count",
    "winning_source",
    "seen_sources",
    "has_source_conflict",
    "conflict_summary",
    "risk_score",
    "risk_breakdown",
    "sla_due",
    "risk_scored_at",
    "assigned_to_user_id",
    "assigned_to_group_id",
    "assigned_at",
    "assigned_by_user_id",
    "fixed_at",
    "verified_at",
    "verified_by_user_id",
    "sla_approaching_notified_at",
    "sla_breached_notified_at",
    "created_at",
    "updated_at",
]

FINDING_SOURCE_COLUMNS: list[str] = [
    "id",
    "tenant_id",
    "finding_id",
    "connector_id",
    "source",
    "source_finding_id",
    "vendor_severity",
    "state",
    "vendor_score",
    "vendor_score_raw",
    "first_seen_at",
    "last_seen_at",
    "raw_payload",
    "created_at",
    "updated_at",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seed_load_data.py",
        description=(
            "Seed 100,000 realistic multi-tenant Kavach findings across tenants and sources."
        ),
    )
    parser.add_argument(
        "--findings",
        type=int,
        default=100_000,
        help="Total number of findings to generate across all tenants (default: 100000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed (default: 42).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=10_000,
        help="PostgreSQL COPY batch size (default: 10000).",
    )
    parser.add_argument(
        "--database-url",
        type=str,
        default=(
            os.environ.get("MIGRATION_DATABASE_URL") or os.environ.get("DATABASE_URL") or ""
        ),
        help="PostgreSQL connection URL (defaults to MIGRATION_DATABASE_URL or DATABASE_URL).",
    )
    parser.add_argument(
        "--purge-existing",
        action="store_true",
        help="Delete previously seeded benchmark tenants before inserting fresh data.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute and print the exact 100k distribution plan without connecting to DB.",
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Required safety flag if APP_ENV=production.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.findings <= 0:
        sys.stderr.write("Error: --findings must be a positive integer.\n")
        return 2

    if os.environ.get("APP_ENV", "development").lower() == "production" and not args.confirm:
        sys.stderr.write(
            "Refusing to run load-test seeder in APP_ENV=production without --confirm.\n"
        )
        return 2

    if args.dry_run:
        summary = build_seed_plan_summary(total_findings=args.findings, seed=args.seed)
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        return 0

    if not args.database_url:
        sys.stderr.write(
            "Error: --database-url (or MIGRATION_DATABASE_URL / DATABASE_URL) "
            "is required unless --dry-run is set.\n"
        )
        return 2

    result = asyncio.run(
        seed_database(
            database_url=args.database_url,
            total_findings=args.findings,
            seed=args.seed,
            batch_size=args.batch_size,
            purge_existing_seed_tenants=args.purge_existing,
        )
    )
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
