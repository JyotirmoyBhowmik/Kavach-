"""Pure OS- and ecosystem-aware remediation command synthesis with strict shell token validation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

TEST_REQUIRED_NOTICE = "TO BE TESTED IN STAGING BEFORE PRODUCTION ROLLOUT"

_SAFE_PACKAGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9@._+:~/-]{1,128}$")
_SAFE_VERSION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+:~-]{1,96}$")
_SAFE_KB_ID_RE = re.compile(r"^KB\d{5,9}$", re.IGNORECASE)
_SHELL_UNSAFE_SUBSTRINGS: tuple[str, ...] = (
    ";",
    "&",
    "|",
    "`",
    "$",
    "(",
    ")",
    "<",
    ">",
    "\n",
    "\r",
    "\t",
    "'",
    '"',
    "\\",
    " ",
    "..",
)


@dataclass(frozen=True)
class RemediationGuidance:
    """OS-specific remediation guidance paired with explicit staging-test safety notice."""

    os_family: str
    distro: str | None
    ecosystem: str | None
    package_name: str | None
    installed_version: str | None
    fixed_version: str | None
    kb_ids: tuple[str, ...]
    command: str | None
    notes: str
    requires_testing: bool = True
    test_required_notice: str = TEST_REQUIRED_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "os_family": self.os_family,
            "distro": self.distro,
            "ecosystem": self.ecosystem,
            "package_name": self.package_name,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "kb_ids": list(self.kb_ids),
            "command": self.command,
            "notes": self.notes,
            "requires_testing": self.requires_testing,
            "test_required_notice": self.test_required_notice,
        }


def sanitize_package_token(raw: str | None) -> str | None:
    """Validate package identifiers strictly so untrusted input cannot inject shell syntax."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or candidate.startswith("-"):
        return None
    if any(bad in candidate for bad in _SHELL_UNSAFE_SUBSTRINGS):
        return None
    if not _SAFE_PACKAGE_TOKEN_RE.fullmatch(candidate):
        return None
    return candidate


def sanitize_version_token(raw: str | None) -> str | None:
    """Validate package version strings strictly before embedding in upgrade commands."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or candidate.startswith("-"):
        return None
    if any(bad in candidate for bad in _SHELL_UNSAFE_SUBSTRINGS):
        return None
    if not _SAFE_VERSION_TOKEN_RE.fullmatch(candidate):
        return None
    return candidate


def sanitize_kb_ids(raw_kbs: Any) -> tuple[str, ...]:
    """Normalize Microsoft KB identifiers strictly matching ``KB<digits>``."""
    if not isinstance(raw_kbs, list | tuple):
        return ()
    result: list[str] = []
    seen: set[str] = set()
    for item in raw_kbs:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().upper()
        if not cleaned.startswith("KB") and cleaned.isdigit():
            cleaned = f"KB{cleaned}"
        if _SAFE_KB_ID_RE.fullmatch(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return tuple(result)


def _normalize_os_context(
    *,
    os_family: str | None,
    os_name: str | None,
    ecosystem: str | None,
    distro: str | None,
) -> tuple[str, str | None]:
    eco = (ecosystem or "").strip().lower()
    raw_distro = (distro or "").strip().lower() or None
    raw_name = (os_name or "").strip().lower()
    fam = (os_family or "").strip().lower()

    if not fam:
        if eco.startswith("windows") or "windows" in raw_name:
            fam = "windows"
        elif eco in {"deb", "rpm", "apk", "os_kernel"} or any(
            tok in raw_name
            for tok in ("debian", "ubuntu", "rhel", "rocky", "alma", "alpine", "linux")
        ):
            fam = "linux"
        else:
            fam = "unknown"

    resolved_distro = raw_distro
    if not resolved_distro:
        for candidate in (
            "ubuntu",
            "debian",
            "rocky",
            "alma",
            "rhel",
            "centos",
            "fedora",
            "alpine",
        ):
            if candidate in raw_name:
                resolved_distro = candidate
                break
        if resolved_distro is None and fam == "windows":
            resolved_distro = "windows"

    return fam, resolved_distro


def build_remediation_guidance(
    *,
    os_family: str | None,
    os_name: str | None,
    evidence: dict[str, Any] | None,
    fallback_remediation: str | None = None,
) -> RemediationGuidance:
    """Synthesize safe, OS-specific package upgrade or KB commands from finding match evidence."""
    ev = evidence if isinstance(evidence, dict) else {}
    raw_eco = ev.get("ecosystem")
    ecosystem = (
        str(raw_eco).strip().lower() if isinstance(raw_eco, str) and raw_eco.strip() else None
    )
    raw_distro = ev.get("distro")
    distro_hint = (
        str(raw_distro).strip().lower()
        if isinstance(raw_distro, str) and raw_distro.strip()
        else None
    )

    raw_pkg = ev.get("package_name")
    raw_fixed = ev.get("fixed_version")
    raw_installed = ev.get("installed_version")
    if (
        not raw_pkg
        and isinstance(ev.get("affected_packages"), list)
        and ev["affected_packages"]
        and isinstance(ev["affected_packages"][0], dict)
    ):
        first = ev["affected_packages"][0]
        raw_pkg = first.get("package_name") or first.get("name")
        raw_fixed = raw_fixed or first.get("fixed_version")
        raw_installed = raw_installed or first.get("installed_version") or first.get("version")
        if not ecosystem and isinstance(first.get("ecosystem"), str):
            ecosystem = first["ecosystem"].strip().lower()
        if not distro_hint and isinstance(first.get("distro"), str):
            distro_hint = first["distro"].strip().lower()

    kb_ids = sanitize_kb_ids(ev.get("missing_kbs") or ev.get("kb_article_ids"))
    resolved_family, resolved_distro = _normalize_os_context(
        os_family=os_family,
        os_name=os_name,
        ecosystem=ecosystem,
        distro=distro_hint,
    )

    safe_pkg = sanitize_package_token(raw_pkg if isinstance(raw_pkg, str) else None)
    safe_fixed = sanitize_version_token(raw_fixed if isinstance(raw_fixed, str) else None)
    safe_installed = str(raw_installed).strip()[:96] if raw_installed else None

    if raw_pkg and safe_pkg is None:
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=None,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=None,
            notes=(
                "Automated upgrade command withheld because package metadata contained non-standard "
                "characters. Verify package identity manually and test before rollout."
            ),
        )

    # Windows / MSRC KBs
    if resolved_family == "windows" or ecosystem in {
        "windows_update",
        "windows_msi",
        "windows_appx",
    }:
        if kb_ids:
            kb_csv = ", ".join(f"'{kb}'" for kb in kb_ids)
            primary_kb = kb_ids[0]
            cmd = (
                f"# {TEST_REQUIRED_NOTICE}\n"
                f"Get-HotFix -Id {kb_csv}; "
                f"Install-WindowsUpdate -KBArticleID {primary_kb} -AcceptAll -IgnoreReboot"
            )
            notes = (
                f"Apply Microsoft security update {', '.join(kb_ids)} via WSUS, Intune, or "
                f"Microsoft Update Catalog, then reboot and verify patch level."
            )
        elif safe_pkg and safe_fixed:
            cmd = f"# {TEST_REQUIRED_NOTICE}\nwinget upgrade --id {safe_pkg} --version {safe_fixed}"
            notes = f"Upgrade {safe_pkg} to version {safe_fixed} or newer via approved software deployment."
        elif safe_pkg:
            cmd = f"# {TEST_REQUIRED_NOTICE}\nwinget upgrade --id {safe_pkg}"
            notes = f"Upgrade {safe_pkg} to the latest vendor-patched release."
        else:
            cmd = None
            notes = (
                fallback_remediation or "Apply the latest cumulative Windows security update."
            ).strip()
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=cmd,
            notes=notes,
        )

    # Debian / Ubuntu DPKG
    if ecosystem == "deb" or (resolved_distro and resolved_distro.startswith(("debian", "ubuntu"))):
        if safe_pkg and safe_fixed:
            cmd = (
                f"sudo apt-get update && "
                f"sudo apt-get install --only-upgrade -y {safe_pkg}={safe_fixed}"
            )
            notes = f"Upgrade Debian/Ubuntu package {safe_pkg} to fixed version {safe_fixed}."
        elif safe_pkg:
            cmd = f"sudo apt-get update && sudo apt-get install --only-upgrade -y {safe_pkg}"
            notes = f"Upgrade Debian/Ubuntu package {safe_pkg} to latest patched version."
        else:
            cmd = None
            notes = (
                fallback_remediation or "Update affected Debian/Ubuntu packages via apt-get."
            ).strip()
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=cmd,
            notes=notes,
        )

    # RHEL / Rocky / Alma / CentOS / Fedora RPM
    if ecosystem == "rpm" or (
        resolved_distro
        and resolved_distro.startswith(("rhel", "rocky", "alma", "centos", "fedora"))
    ):
        if safe_pkg and safe_fixed:
            cmd = f"sudo dnf upgrade -y {safe_pkg}-{safe_fixed}"
            notes = f"Upgrade RPM package {safe_pkg} to fixed release {safe_fixed}; verify kernel reboot needs."
        elif safe_pkg:
            cmd = f"sudo dnf upgrade -y {safe_pkg}"
            notes = f"Upgrade RPM package {safe_pkg} via dnf/yum from signed vendor repositories."
        else:
            cmd = None
            notes = (fallback_remediation or "Upgrade affected RPM packages via dnf.").strip()
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=cmd,
            notes=notes,
        )

    # Alpine APK
    if ecosystem == "apk" or (resolved_distro and resolved_distro.startswith("alpine")):
        if safe_pkg and safe_fixed:
            cmd = f"sudo apk update && sudo apk add --no-cache '{safe_pkg}>={safe_fixed}'"
            notes = f"Upgrade Alpine package {safe_pkg} to >={safe_fixed} and rebuild container image if ephemeral."
        elif safe_pkg:
            cmd = f"sudo apk update && sudo apk upgrade --no-cache {safe_pkg}"
            notes = f"Upgrade Alpine package {safe_pkg} via apk."
        else:
            cmd = None
            notes = (fallback_remediation or "Upgrade affected Alpine packages via apk.").strip()
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=cmd,
            notes=notes,
        )

    # Language ecosystems
    if ecosystem == "pypi" and safe_pkg:
        target = f"{safe_pkg}>={safe_fixed}" if safe_fixed else safe_pkg
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=f"python3 -m pip install --upgrade '{target}'",
            notes=f"Update Python dependency {target} in lockfile/virtualenv and redeploy.",
        )

    if ecosystem == "npm" and safe_pkg:
        target = f"{safe_pkg}@{safe_fixed}" if safe_fixed else f"{safe_pkg}@latest"
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=f"npm install {target}",
            notes=f"Bump npm dependency {target}, regenerate package-lock.json, and run test suite.",
        )

    if ecosystem == "go" and safe_pkg:
        ver_suffix = f"@v{safe_fixed.lstrip('v')}" if safe_fixed else "@latest"
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=f"go get {safe_pkg}{ver_suffix} && go mod tidy",
            notes=f"Update Go module {safe_pkg}{ver_suffix} and rebuild static binary.",
        )

    if ecosystem == "cargo" and safe_pkg:
        cmd = (
            f"cargo update -p {safe_pkg} --precise {safe_fixed}"
            if safe_fixed
            else f"cargo update -p {safe_pkg}"
        )
        return RemediationGuidance(
            os_family=resolved_family,
            distro=resolved_distro,
            ecosystem=ecosystem,
            package_name=safe_pkg,
            installed_version=safe_installed,
            fixed_version=safe_fixed,
            kb_ids=kb_ids,
            command=cmd,
            notes=f"Update Rust crate {safe_pkg} in Cargo.lock and recompile.",
        )

    # Generic fallback (scanner finding or Linux kernel/system package without distro hint)
    notes = (fallback_remediation or "").strip()
    if not notes:
        if safe_pkg and safe_fixed:
            notes = f"Upgrade {safe_pkg} from {safe_installed or 'current'} to {safe_fixed} using system package manager."
        else:
            notes = "Review finding evidence and apply vendor-recommended patch or compensating control."
    return RemediationGuidance(
        os_family=resolved_family,
        distro=resolved_distro,
        ecosystem=ecosystem,
        package_name=safe_pkg,
        installed_version=safe_installed,
        fixed_version=safe_fixed,
        kb_ids=kb_ids,
        command=None,
        notes=notes,
    )
