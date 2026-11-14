# ADR 0003: DESC ISR Domain 13 Data Residency Enforcement

## Status
Accepted

## Context
Under Dubai Electronic Security Center (DESC) Information Security Regulation (ISR) v2.0 Domain 13 and UAE NESA IAS, critical entity forensic telemetry, host identifiers, and security event logs are restricted from unapproved cross-border egress or transmission to foreign public cloud services.

## Decision
We enforce programmatic residency validation at the network boundary:
1. All inference requests must pass through `SovereignEndpointValidator`.
2. The validator parses the target URI and enforces that the host resolves strictly to local loopback (`127.0.0.1`, `localhost`, local container aliases) or RFC 1918 / ULA private networks.
3. Any attempt to supply a public cloud or external internet URI raises a non-recoverable `SovereignResidencyViolationError`, halting pipeline execution before any payload is dispatched.

## Consequences
- **Positive:** Guarantees 100% compliance with UAE DESC ISR Domain 13 and UAE PDPL data sovereignty mandates.
- **Positive:** Enables sovereign on-premises deployment via Ollama, vLLM, or air-gapped hardware accelerators.
- **Negative:** Cloud-hosted models cannot be queried directly without an authorized local secure proxy tunnel.
