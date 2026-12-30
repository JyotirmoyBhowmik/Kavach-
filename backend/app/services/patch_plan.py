"""Pure patch-plan grouping, OS command suggestion, mitigation, and fleet aggregation engine.

Reuses the existing ecosystem version comparators from ``app.services.matching.comparators``
so target version selection matches vulnerability matching semantics across DPKG, RPM, APK,
PEP 440, SemVer, and Windows builds.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from app.services.matching.comparators import compare_ecosystem_version

FixStatus = Literal["fix_available", "no_fix_available", "wont_fix"]
FleetSortKey = Literal["risk_reduction", "cves_resolved", "hosts_affected", "highest_cvss"]

COMMAND_DISCLAIMER = (
    "Suggestion only — test in staging and confirm change control before running in production."
)

_KERNEL_PREFIXES = (
    "linux-image",
    "linux-headers",
    "linux-lts",
    "linux-virt",
    "linux-generic",
    "linux-aws",
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-uek",
)
_CORE_REBOOT_PACKAGES = frozenset(
    {
        "libc6",
        "glibc",
        "musl",
        "systemd",
        "dbus",
        "microcode-ctl",
        "intel-microcode",
        "amd64-microcode",
    }
)


@dataclass(frozen=True)
class PatchFindingInput:
    """Normalized open finding projection consumed by the patch-plan engine."""

    finding_id: str
    asset_id: str
    asset_name: str
    cve_or_id: str
    title: str
    severity: str
    risk_score: float
    cvss_score: float | None
    is_kev: bool = False
    internet_exposed: bool = False
    status: str = "open"
    os_family: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    match_evidence: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class OsCommandSuggestion:
    package_manager: str
    command: str
    requires_kb_update: bool = False
    disclaimer: str = COMMAND_DISCLAIMER


@dataclass(frozen=True)
class PatchPlanItem:
    package_name: str
    ecosystem: str
    installed_versions: list[str]
    target_version: str | None
    suggested_command: str
    package_manager: str
    command_disclaimer: str
    reboot_required: bool
    reboot_reason: str | None
    cves_resolved: list[str]
    cves_remaining_unfixed: list[str]
    highest_cvss: float | None
    total_risk_reduction: float
    has_kev: bool
    finding_ids: list[str]
    kb_article_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class UnfixableFindingItem:
    finding_id: str
    asset_id: str
    asset_name: str
    cve_or_id: str
    title: str
    fix_status: FixStatus
    package_name: str | None
    ecosystem: str | None
    installed_version: str | None
    severity: str
    cvss_score: float | None
    risk_score: float
    is_kev: bool
    mitigation_guidance: str


@dataclass(frozen=True)
class AssetPatchPlan:
    asset_id: str
    asset_name: str
    os_label: str
    total_fixable_cves: int
    total_unfixable_findings: int
    total_risk_reduction: float
    reboot_required: bool
    command_disclaimer: str
    items: list[PatchPlanItem]
    unfixable_items: list[UnfixableFindingItem]


@dataclass(frozen=True)
class FleetPatchAction:
    package_name: str
    ecosystem: str
    summary: str
    hosts_affected: int
    asset_ids: list[str]
    asset_names: list[str]
    target_versions: list[str]
    cves_resolved_count: int
    cves_resolved: list[str]
    highest_cvss: float | None
    total_risk_reduction: float
    has_kev: bool
    reboot_required: bool
    suggested_command: str
    command_disclaimer: str


@dataclass(frozen=True)
class FleetPatchPlan:
    total_hosts_with_actions: int
    total_unique_cves_fixable: int
    total_risk_reduction: float
    total_no_fix_available: int
    total_wont_fix: int
    sort_by: FleetSortKey
    command_disclaimer: str
    actions: list[FleetPatchAction]
    unfixable_items: list[UnfixableFindingItem]


def classify_fix_status(match_evidence: Mapping[str, Any] | None) -> FixStatus:
    """Classify finding fixability from structured match evidence."""
    if not match_evidence:
        return "no_fix_available"
    status_raw = str(match_evidence.get("status_from_source") or "").strip().lower()
    if bool(match_evidence.get("wont_fix")) or status_raw == "wont_fix":
        return "wont_fix"
    fixed_ver = str(match_evidence.get("fixed_version") or "").strip()
    if fixed_ver:
        return "fix_available"
    missing_kbs = match_evidence.get("missing_kbs") or []
    kb_ids = match_evidence.get("kb_article_ids") or []
    if (isinstance(missing_kbs, list) and missing_kbs) or (isinstance(kb_ids, list) and kb_ids):
        return "fix_available"
    return "no_fix_available"


def build_mitigation_guidance(
    *,
    fix_status: FixStatus,
    package_name: str | None = None,
    ecosystem: str | None = None,
    cve_or_id: str | None = None,
    is_kev: bool = False,
    internet_exposed: bool = False,
) -> str:
    """Return concrete compensating-control guidance when no patch is available or vendor won't fix."""
    if fix_status == "fix_available":
        return ""
    pkg = package_name or "the affected component"
    ref = f" for {cve_or_id}" if cve_or_id else ""
    parts: list[str] = []
    if fix_status == "wont_fix":
        parts.append(
            f"Upstream/distro marked {pkg}{ref} as won't fix with no security patch planned."
        )
    else:
        parts.append(f"No fixed package version is currently published for {pkg}{ref}.")
    if internet_exposed:
        parts.append(
            "Restrict public ingress with firewall/WAF rules or move the service behind VPN/zero-trust proxy."
        )
    else:
        parts.append(
            "Restrict network reachability via segmentation and enforce least-privilege service permissions."
        )
    if is_kev:
        parts.append(
            "Known exploited (KEV): prioritize isolation, enhanced EDR/IDS monitoring, and executive risk review."
        )
    eco = (ecosystem or "").lower()
    if "win" in eco:
        parts.append(
            "Check Microsoft MSRC advisories for registry/feature workarounds and monitor Patch Tuesday."
        )
    else:
        parts.append(
            "Disable unused features/modules if possible, track vendor advisories, and document a time-bound exception or VEX statement."
        )
    return " ".join(parts)


def detect_reboot_required(
    *,
    package_name: str,
    ecosystem: str,
    kb_article_ids: Iterable[str] = (),
) -> tuple[bool, str | None]:
    """Determine whether applying the update typically requires a host reboot."""
    pkg = (package_name or "").strip().lower()
    eco = (ecosystem or "").strip().lower()
    kbs = [k for k in kb_article_ids if k]
    if eco.startswith("windows") or kbs:
        return True, "Windows cumulative/security KB updates typically require a host reboot."
    if any(
        pkg == p or pkg.startswith(f"{p}-") or pkg.startswith(f"{p}_") for p in _KERNEL_PREFIXES
    ):
        return True, "Kernel package update requires a reboot to load the patched kernel."
    if pkg in _CORE_REBOOT_PACKAGES:
        return (
            True,
            f"Core system library/daemon ({package_name}) requires a reboot or full service restart.",
        )
    return False, None


def _norm_range_type_for_ecosystem(ecosystem: str) -> str:
    eco = (ecosystem or "").strip().lower()
    if eco.startswith("deb"):
        return "DPKG"
    if eco.startswith("rpm"):
        return "RPM"
    if eco.startswith("apk"):
        return "APK"
    if eco.startswith("pypi"):
        return "PEP440"
    if eco.startswith("windows"):
        return "WINDOWS_BUILD"
    return "SEMVER"


def build_os_upgrade_command(
    *,
    ecosystem: str,
    package_name: str,
    target_version: str | None,
    kb_article_ids: Iterable[str] = (),
    missing_kbs: Iterable[str] = (),
) -> OsCommandSuggestion:
    """Build an OS-appropriate upgrade command suggestion clearly marked to test first."""
    eco = (ecosystem or "").strip().lower()
    pkg = (package_name or "").strip()
    ver = (target_version or "").strip()
    kbs = list(
        dict.fromkeys([*(str(k) for k in missing_kbs if k), *(str(k) for k in kb_article_ids if k)])
    )

    if eco.startswith("deb"):
        cmd = (
            f"apt-get update && apt-get install {pkg}={ver}"
            if ver
            else f"apt-get update && apt-get install --only-upgrade {pkg}"
        )
        return OsCommandSuggestion(package_manager="apt", command=cmd)
    if eco.startswith("rpm"):
        cmd = f"dnf upgrade {pkg}-{ver}" if ver else f"dnf upgrade {pkg}"
        return OsCommandSuggestion(package_manager="dnf", command=cmd)
    if eco.startswith("apk"):
        cmd = f"apk update && apk upgrade {pkg}"
        return OsCommandSuggestion(package_manager="apk", command=cmd)
    if eco.startswith("windows") or kbs:
        kb_text = ", ".join(kbs) if kbs else "latest cumulative security update"
        cmd = f"Install Windows Update KB ({kb_text}) via Windows Update / WSUS / SCCM and verify build"
        return OsCommandSuggestion(
            package_manager="windows-update", command=cmd, requires_kb_update=True
        )
    if eco.startswith("pypi"):
        cmd = f"pip install --upgrade {pkg}=={ver}" if ver else f"pip install --upgrade {pkg}"
        return OsCommandSuggestion(package_manager="pip", command=cmd)
    if eco.startswith("npm"):
        cmd = f"npm install {pkg}@{ver}" if ver else f"npm update {pkg}"
        return OsCommandSuggestion(package_manager="npm", command=cmd)
    cmd = f"Upgrade {pkg} to {ver}" if ver else f"Upgrade {pkg} to latest patched release"
    return OsCommandSuggestion(package_manager="manual", command=cmd)


def _select_best_target_version(
    fixed_versions: list[str],
    ecosystem: str,
) -> str | None:
    """Pick the single candidate target version that fixes the most CVEs (highest wins ties)."""
    clean = list(dict.fromkeys(v.strip() for v in fixed_versions if v and v.strip()))
    if not clean:
        return None
    if len(clean) == 1:
        return clean[0]
    range_type = _norm_range_type_for_ecosystem(ecosystem)

    best_ver = clean[0]
    best_key: tuple[int, str] = (-1, best_ver)
    for cand in clean:
        fixes_count = 0
        for other in clean:
            cmp_res = compare_ecosystem_version(range_type, ecosystem, cand, other)
            if cmp_res >= 0:
                fixes_count += 1
        if fixes_count > best_key[0]:
            best_key = (fixes_count, cand)
            best_ver = cand
        elif fixes_count == best_key[0]:
            tie_cmp = compare_ecosystem_version(range_type, ecosystem, cand, best_ver)
            if tie_cmp > 0:
                best_ver = cand
    return best_ver


def _is_version_covered(target: str, required_fix: str, ecosystem: str) -> bool:
    cmp_res = compare_ecosystem_version(
        _norm_range_type_for_ecosystem(ecosystem),
        ecosystem,
        target,
        required_fix,
    )
    return cmp_res >= 0


def build_asset_patch_plan(
    *,
    asset_id: str,
    asset_name: str,
    findings: Iterable[PatchFindingInput],
    os_family: str | None = None,
    os_name: str | None = None,
    os_version: str | None = None,
) -> AssetPatchPlan:
    """Group an asset's open findings by package into a minimal suggested patch plan."""
    grouped: dict[tuple[str, str], list[PatchFindingInput]] = defaultdict(list)
    unfixable: list[UnfixableFindingItem] = []

    for f in findings:
        ev = f.match_evidence or {}
        fix_status = classify_fix_status(ev)
        pkg_name = str(ev.get("package_name") or "").strip() or None
        ecosystem = str(ev.get("ecosystem") or "").strip() or (
            "windows" if (f.os_family or os_family or "").lower() == "windows" else "unknown"
        )
        installed = str(ev.get("installed_version") or "").strip() or None

        if fix_status != "fix_available" or (
            not pkg_name and not (ev.get("missing_kbs") or ev.get("kb_article_ids"))
        ):
            mitigation = build_mitigation_guidance(
                fix_status=fix_status if fix_status != "fix_available" else "no_fix_available",
                package_name=pkg_name,
                ecosystem=ecosystem,
                cve_or_id=f.cve_or_id,
                is_kev=f.is_kev,
                internet_exposed=f.internet_exposed,
            )
            unfixable.append(
                UnfixableFindingItem(
                    finding_id=f.finding_id,
                    asset_id=f.asset_id,
                    asset_name=f.asset_name,
                    cve_or_id=f.cve_or_id,
                    title=f.title,
                    fix_status=fix_status if fix_status != "fix_available" else "no_fix_available",
                    package_name=pkg_name,
                    ecosystem=ecosystem,
                    installed_version=installed,
                    severity=f.severity,
                    cvss_score=f.cvss_score,
                    risk_score=round(float(f.risk_score), 1),
                    is_kev=f.is_kev,
                    mitigation_guidance=mitigation,
                )
            )
            continue

        group_pkg = pkg_name or "windows-os"
        grouped[(group_pkg, ecosystem)].append(f)

    items: list[PatchPlanItem] = []
    unique_resolved_cves: set[str] = set()
    total_risk = 0.0
    any_reboot = False

    for (pkg_name, ecosystem), rows in grouped.items():
        fixed_candidates: list[str] = []
        installed_vers: list[str] = []
        kbs: list[str] = []
        missing_kbs: list[str] = []
        for r in rows:
            ev = r.match_evidence or {}
            fv = str(ev.get("fixed_version") or "").strip()
            iv = str(ev.get("installed_version") or "").strip()
            if fv:
                fixed_candidates.append(fv)
            if iv and iv not in installed_vers:
                installed_vers.append(iv)
            kbs.extend(str(k) for k in (ev.get("kb_article_ids") or []) if k)
            missing_kbs.extend(str(k) for k in (ev.get("missing_kbs") or []) if k)

        target = _select_best_target_version(fixed_candidates, ecosystem)
        cves_resolved: list[str] = []
        cves_remaining: list[str] = []
        cvss_vals: list[float] = []
        pkg_risk = 0.0
        has_kev = False

        for r in rows:
            ev = r.match_evidence or {}
            fv = str(ev.get("fixed_version") or "").strip()
            covered = (not fv) or (
                target is not None and _is_version_covered(target, fv, ecosystem)
            )
            if covered:
                if r.cve_or_id not in cves_resolved:
                    cves_resolved.append(r.cve_or_id)
                unique_resolved_cves.add(r.cve_or_id)
                pkg_risk += float(r.risk_score)
                if r.cvss_score is not None:
                    cvss_vals.append(float(r.cvss_score))
                if r.is_kev:
                    has_kev = True
            elif r.cve_or_id not in cves_remaining:
                cves_remaining.append(r.cve_or_id)

        suggestion = build_os_upgrade_command(
            ecosystem=ecosystem,
            package_name=pkg_name,
            target_version=target,
            kb_article_ids=kbs,
            missing_kbs=missing_kbs,
        )
        reboot_req, reboot_reason = detect_reboot_required(
            package_name=pkg_name,
            ecosystem=ecosystem,
            kb_article_ids=[*kbs, *missing_kbs],
        )
        if reboot_req:
            any_reboot = True
        pkg_risk = round(pkg_risk, 1)
        total_risk += pkg_risk

        items.append(
            PatchPlanItem(
                package_name=pkg_name,
                ecosystem=ecosystem,
                installed_versions=installed_vers,
                target_version=target,
                suggested_command=suggestion.command,
                package_manager=suggestion.package_manager,
                command_disclaimer=suggestion.disclaimer,
                reboot_required=reboot_req,
                reboot_reason=reboot_reason,
                cves_resolved=cves_resolved,
                cves_remaining_unfixed=cves_remaining,
                highest_cvss=round(max(cvss_vals), 1) if cvss_vals else None,
                total_risk_reduction=pkg_risk,
                has_kev=has_kev,
                finding_ids=[r.finding_id for r in rows],
                kb_article_ids=list(dict.fromkeys([*missing_kbs, *kbs])),
            )
        )

    items.sort(
        key=lambda i: (
            -i.total_risk_reduction,
            -len(i.cves_resolved),
            -(i.highest_cvss or 0.0),
            i.package_name,
        )
    )
    unfixable.sort(key=lambda u: (-u.risk_score, -(u.cvss_score or 0.0), u.cve_or_id))
    os_label = " ".join(
        p for p in (os_name or os_family or "Unknown OS", os_version or "") if p
    ).strip()

    return AssetPatchPlan(
        asset_id=asset_id,
        asset_name=asset_name,
        os_label=os_label,
        total_fixable_cves=len(unique_resolved_cves),
        total_unfixable_findings=len(unfixable),
        total_risk_reduction=round(total_risk, 1),
        reboot_required=any_reboot,
        command_disclaimer=COMMAND_DISCLAIMER,
        items=items,
        unfixable_items=unfixable,
    )


def build_fleet_patch_plan(
    findings: Iterable[PatchFindingInput],
    *,
    sort_by: FleetSortKey = "risk_reduction",
) -> FleetPatchPlan:
    """Aggregate open findings into fleet-level package actions sorted by risk reduction."""
    by_asset: dict[str, list[PatchFindingInput]] = defaultdict(list)
    asset_meta: dict[str, PatchFindingInput] = {}
    for f in findings:
        by_asset[f.asset_id].append(f)
        asset_meta.setdefault(f.asset_id, f)

    fleet_actions_raw: dict[tuple[str, str], dict[str, Any]] = {}
    all_unfixable: list[UnfixableFindingItem] = []
    hosts_with_actions: set[str] = set()
    unique_cves_all: set[str] = set()
    total_risk_all = 0.0

    for aid, rows in by_asset.items():
        meta = asset_meta[aid]
        plan = build_asset_patch_plan(
            asset_id=aid,
            asset_name=meta.asset_name,
            findings=rows,
            os_family=meta.os_family,
            os_name=meta.os_name,
            os_version=meta.os_version,
        )
        all_unfixable.extend(plan.unfixable_items)
        if plan.items:
            hosts_with_actions.add(aid)
        for item in plan.items:
            key = (item.package_name, item.ecosystem)
            bucket = fleet_actions_raw.setdefault(
                key,
                {
                    "asset_ids": [],
                    "asset_names": [],
                    "target_versions": [],
                    "cves": set(),
                    "cvss_scores": [],
                    "risk_reduction": 0.0,
                    "has_kev": False,
                    "reboot_required": False,
                    "suggested_command": item.suggested_command,
                },
            )
            if aid not in bucket["asset_ids"]:
                bucket["asset_ids"].append(aid)
                bucket["asset_names"].append(meta.asset_name)
            if item.target_version and item.target_version not in bucket["target_versions"]:
                bucket["target_versions"].append(item.target_version)
            bucket["cves"].update(item.cves_resolved)
            unique_cves_all.update(item.cves_resolved)
            if item.highest_cvss is not None:
                bucket["cvss_scores"].append(item.highest_cvss)
            bucket["risk_reduction"] += item.total_risk_reduction
            total_risk_all += item.total_risk_reduction
            bucket["has_kev"] = bucket["has_kev"] or item.has_kev
            bucket["reboot_required"] = bucket["reboot_required"] or item.reboot_required

    actions: list[FleetPatchAction] = []
    for (pkg_name, ecosystem), b in fleet_actions_raw.items():
        hosts_cnt = len(b["asset_ids"])
        cve_list = sorted(b["cves"])
        cve_cnt = len(cve_list)
        host_word = "host" if hosts_cnt == 1 else "hosts"
        cve_word = "CVE" if cve_cnt == 1 else "CVEs"
        verb = "install Windows KB update for" if ecosystem.startswith("windows") else "upgrade"
        summary = f"{verb} {pkg_name} on {hosts_cnt} {host_word} fixes {cve_cnt} {cve_word}"
        actions.append(
            FleetPatchAction(
                package_name=pkg_name,
                ecosystem=ecosystem,
                summary=summary,
                hosts_affected=hosts_cnt,
                asset_ids=b["asset_ids"],
                asset_names=b["asset_names"],
                target_versions=sorted(b["target_versions"]),
                cves_resolved_count=cve_cnt,
                cves_resolved=cve_list,
                highest_cvss=round(max(b["cvss_scores"]), 1) if b["cvss_scores"] else None,
                total_risk_reduction=round(b["risk_reduction"], 1),
                has_kev=b["has_kev"],
                reboot_required=b["reboot_required"],
                suggested_command=b["suggested_command"],
                command_disclaimer=COMMAND_DISCLAIMER,
            )
        )

    if sort_by == "cves_resolved":
        actions.sort(
            key=lambda a: (-a.cves_resolved_count, -a.total_risk_reduction, a.package_name)
        )
    elif sort_by == "hosts_affected":
        actions.sort(key=lambda a: (-a.hosts_affected, -a.total_risk_reduction, a.package_name))
    elif sort_by == "highest_cvss":
        actions.sort(
            key=lambda a: (-(a.highest_cvss or 0.0), -a.total_risk_reduction, a.package_name)
        )
    else:
        actions.sort(
            key=lambda a: (-a.total_risk_reduction, -a.cves_resolved_count, a.package_name)
        )

    all_unfixable.sort(key=lambda u: (-u.risk_score, -(u.cvss_score or 0.0), u.cve_or_id))
    return FleetPatchPlan(
        total_hosts_with_actions=len(hosts_with_actions),
        total_unique_cves_fixable=len(unique_cves_all),
        total_risk_reduction=round(total_risk_all, 1),
        total_no_fix_available=sum(1 for u in all_unfixable if u.fix_status == "no_fix_available"),
        total_wont_fix=sum(1 for u in all_unfixable if u.fix_status == "wont_fix"),
        sort_by=sort_by,
        command_disclaimer=COMMAND_DISCLAIMER,
        actions=actions,
        unfixable_items=all_unfixable,
    )
