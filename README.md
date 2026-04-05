# Cloud Security Architect POC — InvitISE

Demonstrates cloud security architecture capabilities for the InvitISE Cloud Security Architect role, covering automated security posture assessment, Kubernetes security policy enforcement, and compliance framework mapping.

## Architecture

```
src/
  cloud_security_posture.py   - Multi-cloud security posture assessment (AWS Security Hub, Azure Defender, CIS Benchmarks)
  k8s_security_policies.py    - Kubernetes security policy engine (OPA/Gatekeeper, Falco, Pod Security Standards)
  compliance_framework.py     - Compliance framework mapping engine (NIST 800-53, ISO 27001, CIS controls)
tests/
  test_cloud_security_posture.py
  test_k8s_security_policies.py
  test_compliance_framework.py
config/
  security_baselines.yaml     - CIS/NIST security baseline definitions
  k8s_policies.yaml           - Kubernetes security policy definitions
  compliance_mappings.yaml    - Control framework mappings
```

## Capabilities Demonstrated

- **Cloud Security Posture Assessment**: Evaluates AWS and Azure resources against CIS Benchmarks, NIST 800-53, and custom security baselines. Generates findings with severity ratings and remediation guidance.
- **Kubernetes Security Policies**: OPA/Gatekeeper constraint policy engine, Falco runtime rule evaluation, Pod Security Standards enforcement, and network policy validation.
- **Compliance Framework Mapping**: Maps security controls across NIST 800-53, ISO 27001, and CIS Benchmarks. Tracks control implementation status, generates compliance reports, and identifies gaps.
- **Threat Modelling**: STRIDE-based threat identification for cloud architectures with risk scoring and mitigation recommendations.
- **Identity & Access Governance**: IAM policy analysis, least-privilege validation, stale credential detection, and MFA enforcement checks.

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Tech Stack

Python 3.10+ | PyYAML | pytest

## Author

Sai Kiran Goud Variganti — MSc Cyber Security, Teesside University
