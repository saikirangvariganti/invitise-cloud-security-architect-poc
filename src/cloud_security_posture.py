"""
Cloud Security Posture Assessment Engine

Evaluates AWS and Azure cloud resources against CIS Benchmarks, NIST 800-53,
and custom security baselines. Generates findings with severity ratings and
remediation guidance.
"""
from __future__ import annotations
import yaml
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from pathlib import Path


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class CloudProvider(Enum):
    AWS = "AWS"
    AZURE = "AZURE"


class FindingStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


@dataclass
class SecurityFinding:
    """Represents a single security assessment finding."""
    benchmark_id: str
    title: str
    severity: Severity
    status: FindingStatus
    resource_id: str
    provider: CloudProvider
    remediation: str = ""
    details: dict = field(default_factory=dict)


@dataclass
class CloudResource:
    """Represents a cloud resource to be assessed."""
    resource_id: str
    resource_type: str
    provider: CloudProvider
    region: str
    properties: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)


class SecurityBaseline:
    """Loads and manages security baseline definitions from YAML config."""

    def __init__(self, config_path: str | Path | None = None):
        self.baselines: dict[str, list[dict]] = {}
        if config_path:
            self.load_config(config_path)

    def load_config(self, config_path: str | Path) -> None:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        if "cis_benchmarks" in data:
            for provider, checks in data["cis_benchmarks"].items():
                self.baselines[provider.upper()] = checks

    def get_checks(self, provider: str) -> list[dict]:
        return self.baselines.get(provider.upper(), [])

    def get_check_by_id(self, check_id: str) -> dict | None:
        for checks in self.baselines.values():
            for check in checks:
                if check["id"] == check_id:
                    return check
        return None


class PostureAssessor:
    """Assesses cloud resources against security baselines."""

    # Built-in check functions mapped by check name
    CHECK_REGISTRY: dict[str, Any] = {}

    def __init__(self, baseline: SecurityBaseline | None = None):
        self.baseline = baseline or SecurityBaseline()
        self.findings: list[SecurityFinding] = []
        self._register_default_checks()

    def _register_default_checks(self) -> None:
        self.CHECK_REGISTRY = {
            "root_account_usage": self._check_root_usage,
            "mfa_enabled": self._check_mfa,
            "cloudtrail_enabled": self._check_cloudtrail,
            "cloudtrail_log_validation": self._check_cloudtrail_validation,
            "s3_access_logging": self._check_s3_logging,
            "sg_ssh_restricted": self._check_sg_ssh,
            "sg_rdp_restricted": self._check_sg_rdp,
            "kms_key_rotation": self._check_kms_rotation,
            "mfa_privileged_users": self._check_mfa_privileged,
            "conditional_access_mfa": self._check_conditional_access,
            "defender_enabled": self._check_defender,
            "nsg_ssh_restricted": self._check_nsg_ssh,
            "keyvault_secret_expiry": self._check_keyvault_expiry,
        }

    # --- AWS Checks ---

    def _check_root_usage(self, resource: CloudResource) -> FindingStatus:
        last_used = resource.properties.get("root_last_used_days_ago")
        if last_used is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if last_used > 90 else FindingStatus.FAIL

    def _check_mfa(self, resource: CloudResource) -> FindingStatus:
        mfa = resource.properties.get("mfa_enabled")
        if mfa is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if mfa else FindingStatus.FAIL

    def _check_cloudtrail(self, resource: CloudResource) -> FindingStatus:
        enabled = resource.properties.get("cloudtrail_enabled")
        multi_region = resource.properties.get("cloudtrail_multi_region", False)
        if enabled is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if enabled and multi_region else FindingStatus.FAIL

    def _check_cloudtrail_validation(self, resource: CloudResource) -> FindingStatus:
        validation = resource.properties.get("log_file_validation_enabled")
        if validation is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if validation else FindingStatus.FAIL

    def _check_s3_logging(self, resource: CloudResource) -> FindingStatus:
        logging = resource.properties.get("access_logging_enabled")
        if logging is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if logging else FindingStatus.FAIL

    def _check_sg_ssh(self, resource: CloudResource) -> FindingStatus:
        rules = resource.properties.get("inbound_rules", [])
        for rule in rules:
            if rule.get("port") == 22 and rule.get("source") == "0.0.0.0/0":
                return FindingStatus.FAIL
        return FindingStatus.PASS

    def _check_sg_rdp(self, resource: CloudResource) -> FindingStatus:
        rules = resource.properties.get("inbound_rules", [])
        for rule in rules:
            if rule.get("port") == 3389 and rule.get("source") == "0.0.0.0/0":
                return FindingStatus.FAIL
        return FindingStatus.PASS

    def _check_kms_rotation(self, resource: CloudResource) -> FindingStatus:
        rotation = resource.properties.get("key_rotation_enabled")
        if rotation is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if rotation else FindingStatus.FAIL

    # --- Azure Checks ---

    def _check_mfa_privileged(self, resource: CloudResource) -> FindingStatus:
        mfa = resource.properties.get("mfa_enforced_privileged")
        if mfa is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if mfa else FindingStatus.FAIL

    def _check_conditional_access(self, resource: CloudResource) -> FindingStatus:
        ca = resource.properties.get("conditional_access_mfa_required")
        if ca is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if ca else FindingStatus.FAIL

    def _check_defender(self, resource: CloudResource) -> FindingStatus:
        enabled = resource.properties.get("defender_enabled")
        if enabled is None:
            return FindingStatus.NOT_APPLICABLE
        return FindingStatus.PASS if enabled else FindingStatus.FAIL

    def _check_nsg_ssh(self, resource: CloudResource) -> FindingStatus:
        rules = resource.properties.get("inbound_rules", [])
        for rule in rules:
            if rule.get("port") == 22 and rule.get("source") == "*":
                return FindingStatus.FAIL
        return FindingStatus.PASS

    def _check_keyvault_expiry(self, resource: CloudResource) -> FindingStatus:
        secrets = resource.properties.get("secrets", [])
        if not secrets:
            return FindingStatus.NOT_APPLICABLE
        for secret in secrets:
            if not secret.get("has_expiry", False):
                return FindingStatus.FAIL
        return FindingStatus.PASS

    def assess_resource(self, resource: CloudResource) -> list[SecurityFinding]:
        """Assess a single resource against all applicable checks."""
        provider_key = resource.provider.value
        checks = self.baseline.get_checks(provider_key)
        findings = []
        for check_def in checks:
            check_fn = self.CHECK_REGISTRY.get(check_def["check"])
            if check_fn is None:
                continue
            status = check_fn(resource)
            finding = SecurityFinding(
                benchmark_id=check_def["id"],
                title=check_def["title"],
                severity=Severity(check_def["severity"]),
                status=status,
                resource_id=resource.resource_id,
                provider=resource.provider,
                remediation=self._get_remediation(check_def["check"]),
            )
            findings.append(finding)
        self.findings.extend(findings)
        return findings

    def assess_resources(self, resources: list[CloudResource]) -> list[SecurityFinding]:
        """Assess multiple resources."""
        all_findings = []
        for resource in resources:
            all_findings.extend(self.assess_resource(resource))
        return all_findings

    def get_posture_score(self) -> float:
        """Calculate overall security posture score (0-100)."""
        if not self.findings:
            return 100.0
        applicable = [f for f in self.findings if f.status != FindingStatus.NOT_APPLICABLE]
        if not applicable:
            return 100.0
        passed = sum(1 for f in applicable if f.status == FindingStatus.PASS)
        return round((passed / len(applicable)) * 100, 2)

    def get_findings_by_severity(self) -> dict[str, list[SecurityFinding]]:
        """Group findings by severity level."""
        grouped: dict[str, list[SecurityFinding]] = {}
        for finding in self.findings:
            key = finding.severity.value
            grouped.setdefault(key, []).append(finding)
        return grouped

    def get_failed_findings(self) -> list[SecurityFinding]:
        """Return only failed findings."""
        return [f for f in self.findings if f.status == FindingStatus.FAIL]

    def get_compliance_summary(self) -> dict:
        """Generate a compliance summary report."""
        total = len(self.findings)
        passed = sum(1 for f in self.findings if f.status == FindingStatus.PASS)
        failed = sum(1 for f in self.findings if f.status == FindingStatus.FAIL)
        na = sum(1 for f in self.findings if f.status == FindingStatus.NOT_APPLICABLE)
        return {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "not_applicable": na,
            "posture_score": self.get_posture_score(),
            "critical_failures": sum(
                1 for f in self.findings
                if f.status == FindingStatus.FAIL and f.severity == Severity.CRITICAL
            ),
            "high_failures": sum(
                1 for f in self.findings
                if f.status == FindingStatus.FAIL and f.severity == Severity.HIGH
            ),
        }

    def _get_remediation(self, check_name: str) -> str:
        remediations = {
            "root_account_usage": "Remove root account access keys and enable MFA on the root account. Use IAM users for daily operations.",
            "mfa_enabled": "Enable MFA for all IAM users, especially those with console access.",
            "cloudtrail_enabled": "Enable CloudTrail in all regions with multi-region trail configuration.",
            "cloudtrail_log_validation": "Enable log file validation on all CloudTrail trails.",
            "s3_access_logging": "Enable server access logging on all S3 buckets.",
            "sg_ssh_restricted": "Restrict SSH (port 22) access to specific IP ranges instead of 0.0.0.0/0.",
            "sg_rdp_restricted": "Restrict RDP (port 3389) access to specific IP ranges instead of 0.0.0.0/0.",
            "kms_key_rotation": "Enable automatic annual key rotation for all KMS keys.",
            "mfa_privileged_users": "Enforce MFA for all privileged Azure AD users via Conditional Access.",
            "conditional_access_mfa": "Configure Conditional Access policies to require MFA for all users.",
            "defender_enabled": "Enable Microsoft Defender for Cloud on all subscriptions.",
            "nsg_ssh_restricted": "Restrict SSH access in NSG rules to specific IP ranges.",
            "keyvault_secret_expiry": "Set expiry dates on all Key Vault secrets and implement rotation.",
        }
        return remediations.get(check_name, "Review and remediate according to security baseline.")

    def reset(self) -> None:
        """Clear all findings."""
        self.findings.clear()


class ThreatModel:
    """STRIDE-based threat modelling for cloud architectures."""

    STRIDE_CATEGORIES = {
        "Spoofing": "Impersonating something or someone",
        "Tampering": "Modifying data or code",
        "Repudiation": "Claiming not to have performed an action",
        "Information Disclosure": "Exposing information to unauthorized parties",
        "Denial of Service": "Denying or degrading service to users",
        "Elevation of Privilege": "Gaining capabilities without proper authorization",
    }

    @dataclass
    class Threat:
        category: str
        description: str
        target: str
        risk_score: float  # 0.0 - 10.0
        mitigation: str
        status: str = "identified"  # identified, mitigated, accepted

    def __init__(self):
        self.threats: list[ThreatModel.Threat] = []
        self.architecture_components: list[str] = []

    def add_component(self, component: str) -> None:
        if component not in self.architecture_components:
            self.architecture_components.append(component)

    def identify_threat(
        self, category: str, description: str, target: str,
        risk_score: float, mitigation: str
    ) -> Threat:
        if category not in self.STRIDE_CATEGORIES:
            raise ValueError(f"Invalid STRIDE category: {category}")
        if not 0.0 <= risk_score <= 10.0:
            raise ValueError(f"Risk score must be 0.0-10.0, got {risk_score}")
        threat = self.Threat(
            category=category,
            description=description,
            target=target,
            risk_score=risk_score,
            mitigation=mitigation,
        )
        self.threats.append(threat)
        return threat

    def get_threats_by_category(self) -> dict[str, list[Threat]]:
        grouped: dict[str, list[ThreatModel.Threat]] = {}
        for threat in self.threats:
            grouped.setdefault(threat.category, []).append(threat)
        return grouped

    def get_high_risk_threats(self, threshold: float = 7.0) -> list[Threat]:
        return [t for t in self.threats if t.risk_score >= threshold]

    def get_risk_summary(self) -> dict:
        if not self.threats:
            return {"total": 0, "average_risk": 0.0, "max_risk": 0.0, "high_risk_count": 0}
        scores = [t.risk_score for t in self.threats]
        return {
            "total": len(self.threats),
            "average_risk": round(sum(scores) / len(scores), 2),
            "max_risk": max(scores),
            "high_risk_count": len(self.get_high_risk_threats()),
        }

    def mitigate_threat(self, index: int) -> None:
        if 0 <= index < len(self.threats):
            self.threats[index].status = "mitigated"

    def accept_threat(self, index: int) -> None:
        if 0 <= index < len(self.threats):
            self.threats[index].status = "accepted"


class IAMAnalyzer:
    """Identity & Access Management analysis — least privilege, stale credentials, MFA."""

    @dataclass
    class IAMEntity:
        entity_id: str
        entity_type: str  # user, role, service_account
        provider: CloudProvider
        permissions: list[str] = field(default_factory=list)
        last_used_days: int | None = None
        mfa_enabled: bool = False
        is_admin: bool = False

    def __init__(self):
        self.entities: list[IAMAnalyzer.IAMEntity] = []

    def add_entity(self, entity: IAMEntity) -> None:
        self.entities.append(entity)

    def find_stale_accounts(self, threshold_days: int = 90) -> list[IAMEntity]:
        return [
            e for e in self.entities
            if e.last_used_days is not None and e.last_used_days > threshold_days
        ]

    def find_overprivileged(self) -> list[IAMEntity]:
        return [
            e for e in self.entities
            if e.is_admin and e.entity_type != "role"
        ]

    def find_mfa_missing(self) -> list[IAMEntity]:
        return [
            e for e in self.entities
            if e.entity_type == "user" and not e.mfa_enabled
        ]

    def get_iam_risk_summary(self) -> dict:
        stale = self.find_stale_accounts()
        overprivileged = self.find_overprivileged()
        no_mfa = self.find_mfa_missing()
        return {
            "total_entities": len(self.entities),
            "stale_accounts": len(stale),
            "overprivileged_accounts": len(overprivileged),
            "missing_mfa": len(no_mfa),
            "risk_score": min(10.0, len(stale) * 0.5 + len(overprivileged) * 2.0 + len(no_mfa) * 1.0),
        }
