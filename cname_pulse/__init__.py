"""cname-pulse: High-speed dangling CNAME & cloud takeover auditor."""

from .analyzer import analyze_batch, analyze_resolution
from .models import (
    DNSResolution,
    ProbeResult,
    ProviderSignature,
    ScanConfidence,
    ScanStatus,
)
from .signatures import (
    PROVIDER_SIGNATURES,
    match_fingerprint,
    match_provider_by_cname,
)

__version__ = "0.2.0"
__all__ = [
    "__version__",
    "ScanConfidence",
    "ScanStatus",
    "ProviderSignature",
    "DNSResolution",
    "ProbeResult",
    "PROVIDER_SIGNATURES",
    "match_provider_by_cname",
    "match_fingerprint",
    "analyze_resolution",
    "analyze_batch",
]
