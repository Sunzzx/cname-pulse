# cname-pulse

Defensive dangling-CNAME and cloud subdomain-takeover auditor.

Offline signature catalog + pure analyzer (no network required for classification).
Feed DNS resolution snapshots (and optional HTTP body/status) to get actionable `ProbeResult`s.

## Install

```bash
uv sync --extra dev
# or
pip install -e ".[dev]"
```

## Usage

```python
from cname_pulse import DNSResolution, analyze_resolution

res = DNSResolution(
    domain="blog.example.com",
    cname_chain=["missing.github.io"],
    final_cname="missing.github.io",
    is_nxdomain=True,
)
probe = analyze_resolution(res)
assert probe.is_actionable
print(probe.status, probe.provider, probe.remediation)
```

## Tests

```bash
uv run pytest -q
```

## License

MIT
