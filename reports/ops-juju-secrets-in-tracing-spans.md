---
title: Juju secret contents recorded in exported tracing spans
summary: With tracing on, ops copies the plaintext of every Juju secret a charm sets into its trace spans, so anyone who can read the tracing backend gets the secrets.
ghsa: GHSA-4356-5g33-3qrp
repo: canonical/operator
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:N/A:N
score: 6.8
cwes: [CWE-532]
ecosystem: pypi
packages:
  - { name: ops, affected: '>= 3.4.0, <= 3.8.2', patched: 3.8.3 }
fixes:
  - https://github.com/canonical/operator/commit/87f26473f513d7da050d8fbb41bc9563adf3814f
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: tonyandrewmeyer, role: coordinator }
  - { login: tonyandrewmeyer, role: remediation_developer }
  - { login: hpidcock, role: coordinator }
  - { login: james-garner-canonical, role: coordinator }
timeline:
  - { date: 2026-09-29, event: reported }
  - { date: 2026-09-29, event: triaged }
  - { date: 2026-10-01, event: patched }
  - { date: 2026-10-01, event: released, note: 3.8.3 }
  - { date: 2026-10-01, event: published }
links:
  - { label: 3.8.3 release notes, url: 'https://github.com/canonical/operator/releases/tag/3.8.3' }
---

## Summary

When a charm has tracing enabled, `ops` writes the plaintext content of every Juju secret it sets or adds into an OpenTelemetry span attribute, which `ops-tracing` then potentially exports to the configured OTLP backend. Any operator who can read the tracing store (Tempo, Jaeger) sees secret values that Juju otherwise only grants to specific units.

## Proof of concept

Install the published wheels, then run the script:

```
pip install ops==3.8.2 opentelemetry-sdk==1.45.0
```

```python
import os
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

exporter = InMemorySpanExporter()
provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(exporter))
trace.set_tracer_provider(provider)

os.environ.update({'JUJU_VERSION': '3.6.0', 'JUJU_UNIT_NAME': 'myapp/0', 'JUJU_MODEL_NAME': 'prod', 'JUJU_MODEL_UUID': 'x', 'JUJU_CHARM_DIR': '/tmp', 'JUJU_DISPATCH_PATH': 'hooks/install'})

import ops.model
ops.model._ModelBackend().secret_set('secret:cscaabbccddeeffgghh', content={'password': 'hunter2'})
```

The `secret-set` hook tool is absent here, so the backend call raises, but the span attribute is set first. The exported span carries `kwargs=[..., "content={'password': 'hunter2'}", ...]`. `ops_tracing._otlp_json` serialises every span attribute with no redaction, so the value reaches the OTLP endpoint. `secret_add` behaves the same way.

## Impact

Charm secrets hold database passwords, API tokens and TLS keys, and Juju scopes access to them per unit via `secret-grant`. Tracing backends are typically shared across an observability estate and read by SREs who were never granted those secrets, so the disclosure crosses a trust boundary. It affects any charm that manages secrets while tracing is enabled and a tracing relation is added, and the operator has no reason to expect enabling tracing to export secret values.

Relation data should not contain secrets or other confidential information, but sometimes does. Setting relation data from `ops`, has the same flaw (in the same set of releases) so is also impacted by this issue.
