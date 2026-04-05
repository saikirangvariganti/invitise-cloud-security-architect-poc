"""
Kubernetes Security Policy Engine

OPA/Gatekeeper constraint policy evaluation, Falco runtime rule processing,
Pod Security Standards enforcement, and network policy validation.
"""
from __future__ import annotations
import yaml
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from pathlib import Path


class PolicyEnforcement(Enum):
    DENY = "deny"
    WARN = "warn"
    AUDIT = "audit"


class PolicyResult(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    ERROR = "ERROR"


class PSSLevel(Enum):
    PRIVILEGED = "privileged"
    BASELINE = "baseline"
    RESTRICTED = "restricted"


@dataclass
class PolicyViolation:
    """A single policy violation."""
    policy_name: str
    kind: str
    resource_name: str
    namespace: str
    severity: str
    enforcement: PolicyEnforcement
    message: str
    result: PolicyResult


@dataclass
class K8sWorkload:
    """Represents a Kubernetes workload to be evaluated."""
    name: str
    namespace: str
    kind: str  # Pod, Deployment, StatefulSet, DaemonSet
    containers: list[dict] = field(default_factory=list)
    security_context: dict = field(default_factory=dict)
    labels: dict = field(default_factory=dict)
    annotations: dict = field(default_factory=dict)
    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False


@dataclass
class FalcoAlert:
    """A Falco runtime alert."""
    rule_name: str
    severity: str
    container_name: str
    output: str
    fields: dict = field(default_factory=dict)


class OPAConstraintEngine:
    """Evaluates Kubernetes workloads against OPA/Gatekeeper constraint policies."""

    def __init__(self, config_path: str | Path | None = None):
        self.constraints: list[dict] = []
        if config_path:
            self.load_config(config_path)

    def load_config(self, config_path: str | Path) -> None:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        self.constraints = data.get("opa_constraints", [])

    def add_constraint(self, constraint: dict) -> None:
        self.constraints.append(constraint)

    def evaluate_workload(self, workload: K8sWorkload) -> list[PolicyViolation]:
        """Evaluate a workload against all applicable constraints."""
        violations = []
        for constraint in self.constraints:
            if workload.kind not in constraint.get("match_kinds", []):
                continue
            violation = self._check_constraint(workload, constraint)
            if violation:
                violations.append(violation)
        return violations

    def evaluate_workloads(self, workloads: list[K8sWorkload]) -> list[PolicyViolation]:
        all_violations = []
        for workload in workloads:
            all_violations.extend(self.evaluate_workload(workload))
        return all_violations

    def _check_constraint(self, workload: K8sWorkload, constraint: dict) -> PolicyViolation | None:
        check_name = constraint["name"]
        enforcement = PolicyEnforcement(constraint["enforcement"])

        # Dispatch to specific check method
        check_methods = {
            "deny-privileged-containers": self._check_privileged,
            "deny-host-network": self._check_host_network,
            "require-resource-limits": self._check_resource_limits,
            "deny-latest-tag": self._check_latest_tag,
            "require-readonly-rootfs": self._check_readonly_rootfs,
            "deny-host-pid": self._check_host_pid,
            "require-non-root": self._check_non_root,
            "deny-capability-escalation": self._check_capability_escalation,
        }

        check_fn = check_methods.get(check_name)
        if check_fn is None:
            return None

        failed, message = check_fn(workload)
        if not failed:
            return None

        result = PolicyResult.FAIL if enforcement == PolicyEnforcement.DENY else PolicyResult.WARN
        return PolicyViolation(
            policy_name=check_name,
            kind=constraint["kind"],
            resource_name=workload.name,
            namespace=workload.namespace,
            severity=constraint["severity"],
            enforcement=enforcement,
            message=message,
            result=result,
        )

    def _check_privileged(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            sc = c.get("security_context", {})
            if sc.get("privileged", False):
                return True, f"Container '{c.get('name', 'unknown')}' runs in privileged mode"
        return False, ""

    def _check_host_network(self, workload: K8sWorkload) -> tuple[bool, str]:
        if workload.host_network:
            return True, f"Workload '{workload.name}' uses host networking"
        return False, ""

    def _check_resource_limits(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            resources = c.get("resources", {})
            if not resources.get("limits"):
                return True, f"Container '{c.get('name', 'unknown')}' has no resource limits"
        return False, ""

    def _check_latest_tag(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            image = c.get("image", "")
            if image.endswith(":latest") or ":" not in image:
                return True, f"Container '{c.get('name', 'unknown')}' uses latest or untagged image: {image}"
        return False, ""

    def _check_readonly_rootfs(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            sc = c.get("security_context", {})
            if not sc.get("read_only_root_filesystem", False):
                return True, f"Container '{c.get('name', 'unknown')}' does not use read-only root filesystem"
        return False, ""

    def _check_host_pid(self, workload: K8sWorkload) -> tuple[bool, str]:
        if workload.host_pid:
            return True, f"Workload '{workload.name}' shares host PID namespace"
        return False, ""

    def _check_non_root(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            sc = c.get("security_context", {})
            if not sc.get("run_as_non_root", False):
                return True, f"Container '{c.get('name', 'unknown')}' does not enforce non-root execution"
        return False, ""

    def _check_capability_escalation(self, workload: K8sWorkload) -> tuple[bool, str]:
        for c in workload.containers:
            sc = c.get("security_context", {})
            if sc.get("allow_privilege_escalation", True):
                return True, f"Container '{c.get('name', 'unknown')}' allows privilege escalation"
        return False, ""

    def get_violation_summary(self, violations: list[PolicyViolation]) -> dict:
        return {
            "total_violations": len(violations),
            "critical": sum(1 for v in violations if v.severity == "CRITICAL"),
            "high": sum(1 for v in violations if v.severity == "HIGH"),
            "medium": sum(1 for v in violations if v.severity == "MEDIUM"),
            "denied": sum(1 for v in violations if v.result == PolicyResult.FAIL),
            "warned": sum(1 for v in violations if v.result == PolicyResult.WARN),
        }


class FalcoRuleEngine:
    """Processes Falco runtime security rules against container events."""

    def __init__(self, config_path: str | Path | None = None):
        self.rules: list[dict] = []
        if config_path:
            self.load_config(config_path)

    def load_config(self, config_path: str | Path) -> None:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        self.rules = data.get("falco_rules", [])

    def add_rule(self, rule: dict) -> None:
        self.rules.append(rule)

    def evaluate_event(self, event: dict) -> list[FalcoAlert]:
        """Evaluate a container event against Falco rules."""
        alerts = []
        for rule in self.rules:
            if self._matches_rule(event, rule):
                alert = FalcoAlert(
                    rule_name=rule["name"],
                    severity=rule["severity"],
                    container_name=event.get("container_name", "unknown"),
                    output=self._format_output(rule["output"], event),
                    fields=event,
                )
                alerts.append(alert)
        return alerts

    def _matches_rule(self, event: dict, rule: dict) -> bool:
        """Check if event matches rule condition keywords."""
        condition = rule.get("condition", "")
        conditions = [c.strip() for c in condition.split(" AND ")]
        event_flags = event.get("flags", [])
        return all(c in event_flags for c in conditions)

    def _format_output(self, template: str, event: dict) -> str:
        output = template
        for key, value in event.items():
            placeholder = f"%{key}"
            output = output.replace(placeholder, str(value))
        return output

    def get_rules_by_severity(self) -> dict[str, list[dict]]:
        grouped: dict[str, list[dict]] = {}
        for rule in self.rules:
            grouped.setdefault(rule["severity"], []).append(rule)
        return grouped


class PodSecurityStandardsChecker:
    """Validates workloads against Kubernetes Pod Security Standards."""

    PSS_CHECKS = {
        "no_privileged_containers": lambda w: not any(
            c.get("security_context", {}).get("privileged", False) for c in w.containers
        ),
        "no_host_network": lambda w: not w.host_network,
        "no_host_pid": lambda w: not w.host_pid,
        "no_host_ipc": lambda w: not w.host_ipc,
        "restricted_capabilities": lambda w: all(
            not c.get("security_context", {}).get("capabilities", {}).get("add")
            for c in w.containers
        ),
        "run_as_non_root": lambda w: all(
            c.get("security_context", {}).get("run_as_non_root", False) for c in w.containers
        ),
        "read_only_root_fs": lambda w: all(
            c.get("security_context", {}).get("read_only_root_filesystem", False) for c in w.containers
        ),
        "no_privilege_escalation": lambda w: all(
            not c.get("security_context", {}).get("allow_privilege_escalation", True) for c in w.containers
        ),
        "seccomp_profile": lambda w: all(
            c.get("security_context", {}).get("seccomp_profile") is not None for c in w.containers
        ),
    }

    def __init__(self, config_path: str | Path | None = None):
        self.levels: list[dict] = []
        if config_path:
            self.load_config(config_path)
        else:
            self._set_defaults()

    def load_config(self, config_path: str | Path) -> None:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        self.levels = data.get("pod_security_standards", {}).get("levels", [])

    def _set_defaults(self) -> None:
        self.levels = [
            {"name": "privileged", "checks": []},
            {"name": "baseline", "checks": [
                "no_privileged_containers", "no_host_network",
                "no_host_pid", "no_host_ipc", "restricted_capabilities"
            ]},
            {"name": "restricted", "checks": [
                "no_privileged_containers", "no_host_network",
                "no_host_pid", "no_host_ipc", "restricted_capabilities",
                "run_as_non_root", "read_only_root_fs",
                "no_privilege_escalation", "seccomp_profile"
            ]},
        ]

    def check_level(self, workload: K8sWorkload, level: PSSLevel) -> dict:
        """Check a workload against a specific PSS level."""
        level_def = next((l for l in self.levels if l["name"] == level.value), None)
        if level_def is None:
            return {"level": level.value, "compliant": False, "errors": ["Unknown level"]}

        checks = level_def.get("checks", [])
        if not checks:
            return {"level": level.value, "compliant": True, "passed": [], "failed": []}

        passed = []
        failed = []
        for check_name in checks:
            check_fn = self.PSS_CHECKS.get(check_name)
            if check_fn and check_fn(workload):
                passed.append(check_name)
            else:
                failed.append(check_name)

        return {
            "level": level.value,
            "compliant": len(failed) == 0,
            "passed": passed,
            "failed": failed,
        }

    def get_max_compliant_level(self, workload: K8sWorkload) -> PSSLevel:
        """Determine the most restrictive PSS level the workload complies with."""
        for level in [PSSLevel.RESTRICTED, PSSLevel.BASELINE, PSSLevel.PRIVILEGED]:
            result = self.check_level(workload, level)
            if result["compliant"]:
                return level
        return PSSLevel.PRIVILEGED


class NetworkPolicyValidator:
    """Validates Kubernetes network policies."""

    @dataclass
    class NetworkPolicy:
        name: str
        namespace: str
        pod_selector: dict = field(default_factory=dict)
        policy_types: list[str] = field(default_factory=list)
        ingress_rules: list[dict] = field(default_factory=list)
        egress_rules: list[dict] = field(default_factory=list)

    def __init__(self):
        self.policies: list[NetworkPolicyValidator.NetworkPolicy] = []

    def add_policy(self, policy: NetworkPolicy) -> None:
        self.policies.append(policy)

    def has_default_deny_ingress(self, namespace: str) -> bool:
        for p in self.policies:
            if (p.namespace == namespace and
                "Ingress" in p.policy_types and
                not p.pod_selector and
                not p.ingress_rules):
                return True
        return False

    def has_default_deny_egress(self, namespace: str) -> bool:
        for p in self.policies:
            if (p.namespace == namespace and
                "Egress" in p.policy_types and
                not p.pod_selector and
                not p.egress_rules):
                return True
        return False

    def validate_namespace(self, namespace: str) -> dict:
        deny_ingress = self.has_default_deny_ingress(namespace)
        deny_egress = self.has_default_deny_egress(namespace)
        ns_policies = [p for p in self.policies if p.namespace == namespace]
        return {
            "namespace": namespace,
            "default_deny_ingress": deny_ingress,
            "default_deny_egress": deny_egress,
            "total_policies": len(ns_policies),
            "zero_trust_compliant": deny_ingress and deny_egress,
        }

    def get_policy_coverage(self, namespaces: list[str]) -> dict:
        results = {ns: self.validate_namespace(ns) for ns in namespaces}
        compliant = sum(1 for r in results.values() if r["zero_trust_compliant"])
        return {
            "namespaces": results,
            "total_namespaces": len(namespaces),
            "zero_trust_compliant": compliant,
            "compliance_pct": round((compliant / len(namespaces)) * 100, 2) if namespaces else 0.0,
        }
