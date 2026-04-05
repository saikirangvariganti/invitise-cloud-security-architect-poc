"""Tests for k8s_security_policies module."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.k8s_security_policies import (
    FalcoAlert, FalcoRuleEngine, K8sWorkload, NetworkPolicyValidator,
    OPAConstraintEngine, PodSecurityStandardsChecker, PolicyEnforcement,
    PolicyResult, PSSLevel,
)

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "k8s_policies.yaml")


# --- OPAConstraintEngine ---

class TestOPAConstraintEngine:
    @pytest.fixture
    def engine(self):
        return OPAConstraintEngine(CONFIG_PATH)

    def _secure_workload(self):
        return K8sWorkload(
            name="secure-app", namespace="prod", kind="Deployment",
            containers=[{
                "name": "app", "image": "app:v1.2.3",
                "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}},
                "security_context": {
                    "privileged": False, "run_as_non_root": True,
                    "read_only_root_filesystem": True, "allow_privilege_escalation": False,
                },
            }],
        )

    def _insecure_workload(self):
        return K8sWorkload(
            name="bad-app", namespace="default", kind="Deployment",
            containers=[{
                "name": "app", "image": "app:latest",
                "security_context": {"privileged": True, "allow_privilege_escalation": True},
            }],
            host_network=True, host_pid=True,
        )

    def test_secure_workload_no_violations(self, engine):
        violations = engine.evaluate_workload(self._secure_workload())
        assert len(violations) == 0

    def test_privileged_container_denied(self, engine):
        violations = engine.evaluate_workload(self._insecure_workload())
        priv = [v for v in violations if v.policy_name == "deny-privileged-containers"]
        assert len(priv) == 1
        assert priv[0].result == PolicyResult.FAIL

    def test_host_network_denied(self, engine):
        violations = engine.evaluate_workload(self._insecure_workload())
        hn = [v for v in violations if v.policy_name == "deny-host-network"]
        assert len(hn) == 1

    def test_latest_tag_denied(self, engine):
        violations = engine.evaluate_workload(self._insecure_workload())
        tag = [v for v in violations if v.policy_name == "deny-latest-tag"]
        assert len(tag) == 1

    def test_host_pid_denied(self, engine):
        violations = engine.evaluate_workload(self._insecure_workload())
        pid = [v for v in violations if v.policy_name == "deny-host-pid"]
        assert len(pid) == 1

    def test_resource_limits_missing(self, engine):
        wl = K8sWorkload(name="no-limits", namespace="default", kind="Deployment",
                         containers=[{"name": "c1", "image": "app:v1", "security_context": {
                             "run_as_non_root": True, "read_only_root_filesystem": True,
                             "allow_privilege_escalation": False}}])
        violations = engine.evaluate_workload(wl)
        limits = [v for v in violations if v.policy_name == "require-resource-limits"]
        assert len(limits) == 1

    def test_non_root_enforced(self, engine):
        wl = K8sWorkload(name="root-app", namespace="default", kind="Deployment",
                         containers=[{"name": "c1", "image": "app:v1",
                                      "resources": {"limits": {"cpu": "100m"}},
                                      "security_context": {"run_as_non_root": False,
                                                           "read_only_root_filesystem": True,
                                                           "allow_privilege_escalation": False}}])
        violations = engine.evaluate_workload(wl)
        nr = [v for v in violations if v.policy_name == "require-non-root"]
        assert len(nr) == 1

    def test_evaluate_multiple_workloads(self, engine):
        violations = engine.evaluate_workloads([self._secure_workload(), self._insecure_workload()])
        assert len(violations) > 0

    def test_violation_summary(self, engine):
        violations = engine.evaluate_workload(self._insecure_workload())
        summary = engine.get_violation_summary(violations)
        assert summary["total_violations"] > 0
        assert "critical" in summary

    def test_unmatched_kind_skipped(self, engine):
        wl = K8sWorkload(name="svc", namespace="default", kind="Service", containers=[])
        violations = engine.evaluate_workload(wl)
        assert len(violations) == 0


# --- FalcoRuleEngine ---

class TestFalcoRuleEngine:
    @pytest.fixture
    def engine(self):
        return FalcoRuleEngine(CONFIG_PATH)

    def test_shell_spawn_detected(self, engine):
        event = {"container_name": "app", "flags": ["container", "shell_spawned"],
                 "user.name": "root", "container.name": "app"}
        alerts = engine.evaluate_event(event)
        assert any(a.rule_name == "Terminal shell in container" for a in alerts)

    def test_sensitive_file_detected(self, engine):
        event = {"container_name": "app", "flags": ["sensitive_file_read", "container"],
                 "fd.name": "/etc/shadow", "container.name": "app"}
        alerts = engine.evaluate_event(event)
        assert any(a.rule_name == "Sensitive file access" for a in alerts)

    def test_no_match_no_alerts(self, engine):
        event = {"container_name": "app", "flags": ["normal_operation"]}
        alerts = engine.evaluate_event(event)
        assert len(alerts) == 0

    def test_rules_by_severity(self, engine):
        grouped = engine.get_rules_by_severity()
        assert "CRITICAL" in grouped or "WARNING" in grouped


# --- PodSecurityStandardsChecker ---

class TestPSSChecker:
    def _restricted_workload(self):
        return K8sWorkload(
            name="restricted-app", namespace="prod", kind="Pod",
            containers=[{
                "name": "app", "image": "app:v1",
                "security_context": {
                    "privileged": False, "run_as_non_root": True,
                    "read_only_root_filesystem": True, "allow_privilege_escalation": False,
                    "seccomp_profile": "RuntimeDefault",
                },
            }],
        )

    def _baseline_workload(self):
        return K8sWorkload(name="baseline-app", namespace="prod", kind="Pod",
                           containers=[{"name": "app", "image": "app:v1",
                                        "security_context": {"privileged": False}}])

    def test_restricted_passes_restricted(self):
        checker = PodSecurityStandardsChecker()
        result = checker.check_level(self._restricted_workload(), PSSLevel.RESTRICTED)
        assert result["compliant"] is True

    def test_baseline_fails_restricted(self):
        checker = PodSecurityStandardsChecker()
        result = checker.check_level(self._baseline_workload(), PSSLevel.RESTRICTED)
        assert result["compliant"] is False

    def test_baseline_passes_baseline(self):
        checker = PodSecurityStandardsChecker()
        result = checker.check_level(self._baseline_workload(), PSSLevel.BASELINE)
        assert result["compliant"] is True

    def test_max_compliant_level_restricted(self):
        checker = PodSecurityStandardsChecker()
        level = checker.get_max_compliant_level(self._restricted_workload())
        assert level == PSSLevel.RESTRICTED

    def test_max_compliant_level_baseline(self):
        checker = PodSecurityStandardsChecker()
        level = checker.get_max_compliant_level(self._baseline_workload())
        assert level == PSSLevel.BASELINE


# --- NetworkPolicyValidator ---

class TestNetworkPolicyValidator:
    def test_default_deny_ingress(self):
        v = NetworkPolicyValidator()
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-ingress", namespace="prod", policy_types=["Ingress"]))
        assert v.has_default_deny_ingress("prod") is True
        assert v.has_default_deny_ingress("dev") is False

    def test_default_deny_egress(self):
        v = NetworkPolicyValidator()
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-egress", namespace="prod", policy_types=["Egress"]))
        assert v.has_default_deny_egress("prod") is True

    def test_zero_trust_compliant(self):
        v = NetworkPolicyValidator()
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-ingress", namespace="prod", policy_types=["Ingress"]))
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-egress", namespace="prod", policy_types=["Egress"]))
        result = v.validate_namespace("prod")
        assert result["zero_trust_compliant"] is True

    def test_policy_coverage(self):
        v = NetworkPolicyValidator()
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-ingress", namespace="prod", policy_types=["Ingress"]))
        v.add_policy(NetworkPolicyValidator.NetworkPolicy(
            name="deny-egress", namespace="prod", policy_types=["Egress"]))
        coverage = v.get_policy_coverage(["prod", "dev"])
        assert coverage["zero_trust_compliant"] == 1
        assert coverage["compliance_pct"] == 50.0
