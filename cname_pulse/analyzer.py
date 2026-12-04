"""Offline dangling-CNAME analysis (no network I/O).

Given a DNS resolution snapshot and optional HTTP body/status, classify
whether a domain is vulnerable, potentially vulnerable, secure, or unresolved.
"""

from __future__ import annotations

from typing import Optional

from .models import (
    DNSResolution,
    ProbeResult,
    ScanConfidence,
    ScanStatus,
)
from .signatures import match_fingerprint, match_provider_by_cname


def _canonical_target(resolution: DNSResolution) -> Optional[str]:
    if resolution.final_cname:
        return resolution.final_cname
    if resolution.cname_chain:
        return resolution.cname_chain[-1]
    return None


def analyze_resolution(
    resolution: DNSResolution,
    *,
    http_status: Optional[int] = None,
    http_body: Optional[str] = None,
) -> ProbeResult:
    """Classify a domain from DNS (+ optional HTTP) evidence.

    Decision order:
    1. DNS error without NXDOMAIN → ERROR
    2. NXDOMAIN + cloud CNAME pattern → VULNERABLE (HIGH)
    3. Cloud CNAME + fingerprint match → VULNERABLE (HIGH)
    4. Cloud CNAME + matching empty/404 status, no A/AAAA → POTENTIALLY_VULNERABLE
    5. Cloud CNAME alone with live IPs and no fingerprint → SECURE / low signal
    6. No CNAME / unresolved apex → UNRESOLVED or SECURE
    """
    domain = resolution.domain
    chain = list(resolution.cname_chain or [])
    target = _canonical_target(resolution)
    provider = match_provider_by_cname(target or "") if target else None
    if provider is None:
        # Also check intermediate chain hops
        for hop in chain:
            provider = match_provider_by_cname(hop)
            if provider is not None:
                target = target or hop
                break

    base = ProbeResult(
        domain=domain,
        cname_chain=chain,
        canonical_target=target,
        ips=list(resolution.ips or []),
        http_status=http_status,
        is_nxdomain=bool(resolution.is_nxdomain),
        provider=provider.name if provider else None,
        severity="INFO",
        status=ScanStatus.SECURE,
        confidence=ScanConfidence.INFORMATIONAL,
    )

    if resolution.error and not resolution.is_nxdomain:
        base.status = ScanStatus.ERROR
        base.details = f"DNS error: {resolution.error}"
        base.confidence = ScanConfidence.LOW
        return base

    if not chain and not target and not resolution.ips:
        base.status = ScanStatus.UNRESOLVED
        base.details = "No CNAME chain and no A/AAAA records"
        base.confidence = ScanConfidence.LOW
        return base

    fp_provider, fp_hit = match_fingerprint(http_body or "", provider)
    if fp_provider is not None and fp_hit:
        base.provider = fp_provider.name
        base.matched_fingerprint = fp_hit
        base.status = ScanStatus.VULNERABLE
        base.confidence = ScanConfidence.HIGH
        base.severity = fp_provider.severity
        base.remediation = fp_provider.remediation
        base.details = f"HTTP fingerprint matched provider '{fp_provider.name}': {fp_hit}"
        return base

    if provider is not None and resolution.is_nxdomain and provider.nxdomain_vulnerable:
        base.status = ScanStatus.VULNERABLE
        base.confidence = ScanConfidence.HIGH
        base.severity = provider.severity
        base.remediation = provider.remediation
        base.details = (
            f"NXDOMAIN on CNAME target matching {provider.name} "
            f"(nxdomain_vulnerable=True)"
        )
        return base

    if provider is not None:
        status_hit = (
            http_status is not None and http_status in (provider.http_status_codes or [])
        )
        no_ips = not resolution.ips
        if status_hit and no_ips:
            base.status = ScanStatus.POTENTIALLY_VULNERABLE
            base.confidence = ScanConfidence.MEDIUM
            base.severity = provider.severity
            base.remediation = provider.remediation
            base.details = (
                f"Cloud CNAME → {provider.name} with HTTP {http_status} and no A/AAAA"
            )
            return base
        if no_ips and http_body is None and http_status is None:
            base.status = ScanStatus.POTENTIALLY_VULNERABLE
            base.confidence = ScanConfidence.LOW
            base.severity = provider.severity
            base.remediation = provider.remediation
            base.details = (
                f"CNAME points at {provider.name} with no A/AAAA; HTTP probe not supplied"
            )
            return base
        base.status = ScanStatus.SECURE
        base.confidence = ScanConfidence.MEDIUM
        base.details = f"CNAME points at {provider.name} but no takeover signals"
        return base

    base.status = ScanStatus.SECURE
    base.confidence = ScanConfidence.MEDIUM
    base.details = "No known cloud takeover signature on CNAME chain"
    return base


def analyze_batch(
    resolutions: list[DNSResolution],
    http_by_domain: Optional[dict[str, tuple[Optional[int], Optional[str]]]] = None,
) -> list[ProbeResult]:
    """Analyze many resolutions; optional map domain → (http_status, body)."""
    http_by_domain = http_by_domain or {}
    out: list[ProbeResult] = []
    for res in resolutions:
        st, body = http_by_domain.get(res.domain, (None, None))
        out.append(analyze_resolution(res, http_status=st, http_body=body))
    return out
