"""Read-only cloud exposure evaluators (AWS, Azure, GCP) with least-privilege policies."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

SENSITIVE_MGMT_PORTS: frozenset[int] = frozenset({22, 3389, 5432, 3306, 6379, 27017, 2375})

AWS_READONLY_IAM_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KavachReadOnlyExposure",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeInstances",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeAddresses",
                "s3:ListAllMyBuckets",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketEncryption",
                "elasticloadbalancing:DescribeLoadBalancers",
            ],
            "Resource": "*",
        }
    ],
}

AZURE_READONLY_ROLES: tuple[str, ...] = ("Reader", "Security Reader")
GCP_READONLY_ROLES: tuple[str, ...] = ("roles/viewer", "roles/iam.securityReviewer")


def _finding(
    *,
    source: str,
    resource_ref: str,
    issue_type: str,
    severity: str,
    internet_exposed: bool,
    remediation: str,
    detail: str,
) -> dict[str, Any]:
    return {
        "source": source,
        "resource_ref": resource_ref,
        "issue_type": issue_type,
        "severity": severity,
        "internet_exposed": internet_exposed,
        "remediation": remediation,
        "provenance": {
            "source": source,
            "detail": detail,
            "retrieved_at": datetime.now(UTC).isoformat(),
        },
    }


def evaluate_cloud_inventory(
    *,
    provider: str,
    buckets: Sequence[dict[str, Any]] = (),
    security_groups: Sequence[dict[str, Any]] = (),
    volumes: Sequence[dict[str, Any]] = (),
    compute_instances: Sequence[dict[str, Any]] = (),
    load_balancers: Sequence[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Flag public storage, open management ports, unencrypted storage, and public exposure."""
    src = f"cloud_{provider.strip().lower()}"
    findings: list[dict[str, Any]] = []

    for b in buckets:
        name = str(b.get("name") or "unknown-bucket")
        if b.get("public"):
            findings.append(
                _finding(
                    source=src,
                    resource_ref=name,
                    issue_type="public_storage_bucket",
                    severity="critical",
                    internet_exposed=True,
                    remediation="Block public access and enforce bucket policies/ACLs.",
                    detail="Storage bucket allows public read/write access.",
                )
            )
        if b.get("encrypted") is False:
            findings.append(
                _finding(
                    source=src,
                    resource_ref=name,
                    issue_type="unencrypted_storage",
                    severity="high",
                    internet_exposed=bool(b.get("public")),
                    remediation="Enable default server-side encryption (SSE/CMEK).",
                    detail="Storage bucket encryption at rest is disabled.",
                )
            )

    for sg in security_groups:
        sg_id = str(sg.get("id") or sg.get("name") or "unknown-sg")
        for rule in sg.get("ingress_rules") or []:
            cidr = str(rule.get("cidr") or "")
            if cidr not in ("0.0.0.0/0", "::/0"):
                continue
            from_p = int(rule.get("from_port", 0))
            to_p = int(rule.get("to_port", from_p))
            exposed_mgmt = [p for p in SENSITIVE_MGMT_PORTS if from_p <= p <= to_p]
            if exposed_mgmt:
                ports_txt = ", ".join(str(p) for p in sorted(exposed_mgmt))
                findings.append(
                    _finding(
                        source=src,
                        resource_ref=sg_id,
                        issue_type="open_management_port",
                        severity="high",
                        internet_exposed=True,
                        remediation=(
                            f"Restrict ingress on port(s) {ports_txt} to VPN/bastion CIDRs."
                        ),
                        detail=f"Ingress {cidr} allows management port(s): {ports_txt}.",
                    )
                )

    for vol in volumes:
        vol_id = str(vol.get("id") or "unknown-volume")
        if vol.get("encrypted") is False:
            findings.append(
                _finding(
                    source=src,
                    resource_ref=vol_id,
                    issue_type="unencrypted_storage",
                    severity="medium",
                    internet_exposed=False,
                    remediation="Snapshot, encrypt with KMS/CMEK, and replace the volume.",
                    detail="Block storage volume is not encrypted at rest.",
                )
            )

    for inst in compute_instances:
        if inst.get("public_ip"):
            ref = str(inst.get("id") or inst.get("name") or "unknown-instance")
            findings.append(
                _finding(
                    source=src,
                    resource_ref=ref,
                    issue_type="internet_exposed_compute",
                    severity="medium",
                    internet_exposed=True,
                    remediation="Remove direct public IP and place behind a load balancer or VPN.",
                    detail=f"Public IP assigned: {inst['public_ip']}.",
                )
            )

    for lb in load_balancers:
        if lb.get("internet_facing"):
            ref = str(lb.get("name") or lb.get("arn") or "unknown-lb")
            findings.append(
                _finding(
                    source=src,
                    resource_ref=ref,
                    issue_type="internet_exposed_load_balancer",
                    severity="low",
                    internet_exposed=True,
                    remediation="Verify WAF rules, TLS policy, and listener restrictions.",
                    detail="Load balancer is internet-facing.",
                )
            )

    return findings


def get_cloud_policy_docs() -> dict[str, Any]:
    """Return documented least-privilege read-only policies for AWS, Azure, and GCP."""
    return {
        "aws": {"policy_document": AWS_READONLY_IAM_POLICY},
        "azure": {"roles": list(AZURE_READONLY_ROLES)},
        "gcp": {"roles": list(GCP_READONLY_ROLES)},
    }
