from cname_pulse.models import ScanStatus, ScanConfidence, ProbeResult

def test_probe_result_actionable():
    p = ProbeResult(domain="test.com", status=ScanStatus.VULNERABLE, confidence=ScanConfidence.HIGH)
    assert p.is_actionable is True

def test_probe_result_secure():
    p = ProbeResult(domain="test.com", status=ScanStatus.SECURE)
    assert p.is_actionable is False
