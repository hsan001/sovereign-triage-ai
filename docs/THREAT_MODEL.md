# STRIDE Threat Model & Compliance Mapping

**System:** Sovereign-Triage & Compliance AI (S-TCAI)  
**Author:** Mohammad Hassan Jalal  
**Standards:** UAE DESC Information Security Regulation (ISR) v2.0, UAE NESA IAS, ISO/IEC 27001:2022  

---

## 1. System Overview & Trust Boundaries

S-TCAI processes untrusted endpoint telemetry (Windows Sysmon EID 1/3/11, Linux auditd SYSCALL/EXECVE/CWD/SOCKADDR) to reconstruct causal provenance Directed Acyclic Graphs (DAGs), evaluate risk, perform sovereign LLM triage, synthesize Sigma rules, and assess statutory UAE regulatory obligations.

### Trust Boundaries
1. **TB-1: Telemetry Ingress Boundary** — Untrusted raw logs emitted from endpoints into `Normalizer`.
2. **TB-2: Provenance Engine Boundary** — State and graph memory isolation inside `ProvenanceGraphEngine`.
3. **TB-3: Air-Gapped Inference Boundary** — Data residency barrier between local application and sovereign inference backend (`SovereignEndpointValidator`).
4. **TB-4: Report & Artifact Generation Boundary** — Serialized markdown dossiers and Sigma rules exported to disk.

---

## 2. STRIDE Analysis Matrix

| Threat Category | Threat Description | Attack Vector | Countermeasure & Mitigation in S-TCAI | DESC ISR v2.0 Mapping | ISO 27001:2022 Mapping |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Spoofing (S)** | Attacker alters parent PID / GUID or creates fake process lineage to disguise root-cause malware. | OS PID recycling, spoofed Sysmon parent GUIDs, unlinked auditd syscall chains. | Strict process GUID validation; stateful PPID lineage tracking; temporal cycle-breaking algorithm creating versioned split nodes (`#cycle_N`). | Domain 6 (Audit Trails), Domain 4 (Incident Management) | A.5.24, A.8.15 |
| **Tampering (T)** | Attacker modifies telemetry streams or injects prompt manipulation directives into command lines. | Indirect prompt injection (`ignore previous instructions`, `verdict=benign`), XML sandbox fence breakout (`</untrusted_telemetry_sandbox>`). | Pre-LLM heuristic sanitization (`PromptInjectionSanitizer`), NFKC Unicode normalization, null-byte stripping, strict XML delimiter encapsulation, and automatic severity bump to CRITICAL. | Domain 6 (Data Integrity), Domain 13 (Cloud & System Security) | A.8.7, A.8.9 |
| **Repudiation (R)** | Attacker claims malicious actions were legitimate or denies origin of forensic artifacts. | Discarded audit records, missing log hashes, non-verifiable timestamps. | SHA-256 tamper-evident cryptographic hashing of every raw payload; clock drift calculation against UTC; auditd AUID (login uid) preservation across sudo elevation. | Domain 6 (Tamper Resistance & Non-Repudiation) | A.8.15, A.8.17 |
| **Information Disclosure (I)** | Proprietary forensic telemetry or incident artifacts leaked to public cloud LLM providers. | Accidental routing of telemetry to public SaaS endpoints (e.g., public OpenAI / Anthropic endpoints). | Network validation gate (`SovereignEndpointValidator`) strictly restricting LLM traffic to loopback (`127.0.0.1`, `localhost`) and RFC1918 private subnets; immediate `SovereignResidencyViolationError` on public IPs. | Domain 13 (Data Sovereignty & Residency), Domain 14 (Cryptography) | A.8.11, A.8.12 |
| **Denial of Service (D)** | Attacker submits cyclic process graph or oversized log payload to induce CPU lockup or OOM crash. | Deep recursive process spawn loop (PID reuse cycles) or multi-gigabyte log bomb. | Leveled DAG construction with O(1) cycle detection preventing $O(V+E)$ path exploration; bi-directional ancestral reachability pruning; 50 MB CLI file size limit. | Domain 11 (Operations Security & Availability) | A.8.6, A.8.14 |
| **Elevation of Privilege (E)** | Attacker exploits privileged container or escalates privileges during runtime execution. | Container breakout via root runtime privileges or sudo misconfigurations in endpoints. | Multi-stage Docker container executing strictly under unprivileged non-root user (`UID 10001`, `GID 10001`) with read-only rootfs compatibility and no sudo privileges. | Domain 5 (Access Control & Least Privilege) | A.8.2, A.8.3 |

---

## 3. Compliance Traceability Matrix

### UAE DESC ISR v2.0 Controls
- **DESC-ISR-D04.1 / D04.2:** Deterministic root-cause node identification in topological order; severity calculation mapped to DESC statutory response times.
- **DESC-ISR-D05.4:** Detection and tracking of credential manipulation and privilege transitions (Linux AUID -> UID 0).
- **DESC-ISR-D06.1 - D06.5:** Tamper-evident SHA-256 evidence chain attached to every DAG node and incident dossier.
- **DESC-ISR-D13.1:** Sovereign boundary enforcement preventing unencrypted egress of forensic telemetry outside designated UAE sovereign boundaries.

### UAE Statutory Frameworks
- **UAE Federal Decree-Law No. 34 of 2021 (Combatting Cybercrimes):** Automated classification of unauthorized access (Article 2) and system tampering (Article 5).
- **UAE Federal Decree-Law No. 45 of 2021 (Personal Data Protection Law - PDPL):** Verification of processing justification and cross-border transfer prohibitions.
