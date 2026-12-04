"""Offline analyzer tests — no network."""

from cname_pulse import (
    DNSResolution,
    ScanConfidence,
    ScanStatus,
    analyze_batch,
    analyze_resolution,
    match_provider_by_cname,
)
from cname_pulse.signatures import PROVIDER_SIGNATURES


def test_provider_catalog_nonempty():
    assert len(PROVIDER_SIGNATURES) >= 8


def test_match_github_pages_cname():
    sig = match_provider_by_cname("user.github.io")
    assert sig is not None
    assert sig.name == "GitHub Pages"


def test_match_s3_website():
    sig = match_provider_by_cname("bucket.s3-website-us-east-1.amazonaws.com")
    assert sig is not None
    assert "S3" in sig.name


def test_nxdomain_github_vulnerable():
    res = DNSResolution(
        domain="blog.example.com",
        cname_chain=["sunzzx-missing.github.io"],
        final_cname="sunzzx-missing.github.io",
        is_nxdomain=True,
    )
    p = analyze_resolution(res)
    assert p.status == ScanStatus.VULNERABLE
    assert p.confidence == ScanConfidence.HIGH
    assert p.is_actionable is True
    assert p.provider == "GitHub Pages"
    assert p.remediation


def test_fingerprint_heroku():
    res = DNSResolution(
        domain="app.example.com",
        cname_chain=["ghost-app-123.herokuapp.com"],
        final_cname="ghost-app-123.herokuapp.com",
        ips=[],
    )
    p = analyze_resolution(
        res,
        http_status=404,
        http_body="<html>No such app</html>",
    )
    assert p.status == ScanStatus.VULNERABLE
    assert p.matched_fingerprint
    assert "Heroku" in (p.provider or "")


def test_secure_when_ips_and_no_fingerprint():
    res = DNSResolution(
        domain="shop.example.com",
        cname_chain=["stores.myshopify.com"],
        final_cname="stores.myshopify.com",
        ips=["23.227.38.65"],
    )
    p = analyze_resolution(res, http_status=200, http_body="Welcome to our store")
    assert p.status == ScanStatus.SECURE
    assert p.is_actionable is False


def test_potentially_vulnerable_no_http():
    res = DNSResolution(
        domain="docs.example.com",
        cname_chain=["orphaned.netlify.app"],
        final_cname="orphaned.netlify.app",
        ips=[],
    )
    p = analyze_resolution(res)
    assert p.status == ScanStatus.POTENTIALLY_VULNERABLE
    assert p.is_actionable is True


def test_unresolved_empty():
    res = DNSResolution(domain="empty.example.com")
    p = analyze_resolution(res)
    assert p.status == ScanStatus.UNRESOLVED


def test_dns_error():
    res = DNSResolution(domain="x.example.com", error="SERVFAIL")
    p = analyze_resolution(res)
    assert p.status == ScanStatus.ERROR


def test_analyze_batch():
    rows = [
        DNSResolution(
            domain="a.example.com",
            cname_chain=["a.github.io"],
            final_cname="a.github.io",
            is_nxdomain=True,
        ),
        DNSResolution(domain="b.example.com", ips=["1.2.3.4"]),
    ]
    out = analyze_batch(rows)
    assert len(out) == 2
    assert out[0].status == ScanStatus.VULNERABLE
    assert out[1].status == ScanStatus.SECURE
