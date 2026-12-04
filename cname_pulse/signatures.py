"""Known cloud provider CNAME takeover signatures (defensive audit catalog)."""

from __future__ import annotations

from typing import List

from .models import ProviderSignature

# Patterns are lowercase; matching is case-insensitive.
PROVIDER_SIGNATURES: List[ProviderSignature] = [
    ProviderSignature(
        name="AWS S3",
        category="Object Storage",
        cname_patterns=[".s3.amazonaws.com", ".s3-website", ".s3."],
        fingerprints=[
            "NoSuchBucket",
            "The specified bucket does not exist",
            "Code: NoSuchBucket",
        ],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove stale CNAME or recreate the S3 bucket / website endpoint.",
        severity="HIGH",
        documentation_url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/website-hosting-custom-domain-walkthrough.html",
    ),
    ProviderSignature(
        name="GitHub Pages",
        category="Static Hosting",
        cname_patterns=[".github.io"],
        fingerprints=[
            "There isn't a GitHub Pages site here",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Unpublish or reclaim the GitHub Pages site, or delete the dangling DNS record.",
        severity="HIGH",
        documentation_url="https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site",
    ),
    ProviderSignature(
        name="Heroku",
        category="PaaS",
        cname_patterns=[".herokuapp.com", ".herokudns.com"],
        fingerprints=["No such app", "no-such-app", "Heroku | No such app"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove the CNAME or reclaim the Heroku app name.",
        severity="HIGH",
        documentation_url="https://devcenter.heroku.com/articles/custom-domains",
    ),
    ProviderSignature(
        name="Shopify",
        category="E-commerce",
        cname_patterns=[".myshopify.com", "shops.myshopify.com"],
        fingerprints=["Sorry, this shop is currently unavailable", "Only one step left"],
        nxdomain_vulnerable=False,
        http_status_codes=[404, 430],
        remediation="Disconnect the domain in Shopify admin or delete the DNS CNAME.",
        severity="HIGH",
        documentation_url="https://help.shopify.com/en/manual/domains",
    ),
    ProviderSignature(
        name="Azure App Service",
        category="Cloud Hosting",
        cname_patterns=[".azurewebsites.net", ".cloudapp.net", ".azurefd.net"],
        fingerprints=["404 Web Site not found", "Error 404 - Web app not found"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove stale CNAME or rebind the Azure App Service custom domain.",
        severity="HIGH",
        documentation_url="https://learn.microsoft.com/en-us/azure/app-service/app-service-web-tutorial-custom-domain",
    ),
    ProviderSignature(
        name="Pantheon",
        category="CMS Hosting",
        cname_patterns=[".pantheonsite.io"],
        fingerprints=["404 error unknown site", "The gods are wise"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Delete dangling DNS or reattach the Pantheon site.",
        severity="MEDIUM",
        documentation_url="https://docs.pantheon.io/guides/domains",
    ),
    ProviderSignature(
        name="Surge.sh",
        category="Static Hosting",
        cname_patterns=[".surge.sh"],
        fingerprints=["project not found", "page not found - surge.sh"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove CNAME or republish the Surge project.",
        severity="MEDIUM",
        documentation_url="https://surge.sh/help/adding-a-custom-domain",
    ),
    ProviderSignature(
        name="Netlify",
        category="Static Hosting",
        cname_patterns=[".netlify.app", ".netlify.com"],
        fingerprints=["Not Found - Request ID", "no server is associated with this domain"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove CNAME or re-add the domain in Netlify DNS settings.",
        severity="HIGH",
        documentation_url="https://docs.netlify.com/domains-https/custom-domains/",
    ),
    ProviderSignature(
        name="Vercel",
        category="Static Hosting",
        cname_patterns=[".vercel.app", "cname.vercel-dns.com"],
        fingerprints=["DEPLOYMENT_NOT_FOUND", "The deployment could not be found on Vercel"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove CNAME or re-assign the domain in the Vercel project.",
        severity="HIGH",
        documentation_url="https://vercel.com/docs/projects/domains",
    ),
    ProviderSignature(
        name="Ghost",
        category="CMS Hosting",
        cname_patterns=[".ghost.io"],
        fingerprints=["The thing you were looking for is no longer here", "Domain Error"],
        nxdomain_vulnerable=True,
        http_status_codes=[404],
        remediation="Remove stale Ghost CNAME or reclaim the publication domain.",
        severity="MEDIUM",
        documentation_url="https://ghost.org/docs/hosting/",
    ),
]


def match_provider_by_cname(target: str) -> ProviderSignature | None:
    """Return the first provider whose CNAME pattern appears in *target*."""
    hay = (target or "").lower()
    if not hay:
        return None
    for sig in PROVIDER_SIGNATURES:
        for pat in sig.cname_patterns:
            if pat.lower() in hay:
                return sig
    return None


def match_fingerprint(body: str, provider: ProviderSignature | None = None) -> tuple[ProviderSignature | None, str | None]:
    """Scan HTTP body for takeover fingerprints.

    Returns (matched_provider, matched_fingerprint_substring).
    """
    text = body or ""
    lower = text.lower()
    catalog = [provider] if provider is not None else PROVIDER_SIGNATURES
    for sig in catalog:
        if sig is None:
            continue
        for fp in sig.fingerprints:
            if fp.lower() in lower:
                return sig, fp
    return None, None
