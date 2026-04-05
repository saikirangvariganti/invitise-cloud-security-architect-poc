"""Tests for cloud_security_posture module."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.cloud_security_posture import (
    CloudProvider, CloudResource, FindingStatus, IAMAnalyzer,
    PostureAssessor, SecurityBaseline, SecurityFinding, Severity, ThreatModel,
)

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "security_baselines.yaml")


# --- SecurityBaseline ---

class TestSecurityBaseline:
    def test_load_config(self):
        bl = SecurityBaseline(CONFIG_PATH)
        assert len(bl.get_checks("AWS")) > 0
        assert len(bl.get_checks("AZURE")) > 0

    def test_get_check_by_id(self):
        bl = SecurityBaseline(CONFIG_PATH)
        check = bl.get_check_by_id("CIS-AWS-1.1")
        assert check is not None
        assert check["severity"] == "CRITICAL"

    def test_get_check_by_id_not_found(self):
        bl = SecurityBaseline(CONFIG_PATH)
        assert bl.get_check_by_id("NONEXISTENT") is None

    def test_get_checks_unknown_provider(self):
        bl = SecurityBaseline(CONFIG_PATH)
        assert bl.get_checks("GCP") == []


# --- PostureAssessor AWS ---

class TestPostureAssessorAWS:
    @pytest.fixture
    def assessor(self):
        return PostureAssessor(SecurityBaseline(CONFIG_PATH))

    def test_root_account_pass(self, assessor):
        resource = CloudResource("acc-1", "account", CloudProvider.AWS, "global",
                                 properties={"root_last_used_days_ago": 120})
        findings = assessor.assess_resource(resource)
        root_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-1.1"]
        assert root_finding[0].status == FindingStatus.PASS

    def test_root_account_fail(self, assessor):
        resource = CloudResource("acc-2", "account", CloudProvider.AWS, "global",
                                 properties={"root_last_used_days_ago": 10})
        findings = assessor.assess_resource(resource)
        root_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-1.1"]
        assert root_finding[0].status == FindingStatus.FAIL

    def test_mfa_pass(self, assessor):
        resource = CloudResource("user-1", "iam_user", CloudProvider.AWS, "global",
                                 properties={"mfa_enabled": True})
        findings = assessor.assess_resource(resource)
        mfa_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-1.2"]
        assert mfa_finding[0].status == FindingStatus.PASS

    def test_mfa_fail(self, assessor):
        resource = CloudResource("user-2", "iam_user", CloudProvider.AWS, "global",
                                 properties={"mfa_enabled": False})
        findings = assessor.assess_resource(resource)
        mfa_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-1.2"]
        assert mfa_finding[0].status == FindingStatus.FAIL

    def test_sg_ssh_open_fail(self, assessor):
        resource = CloudResource("sg-1", "security_group", CloudProvider.AWS, "eu-west-1",
                                 properties={"inbound_rules": [{"port": 22, "source": "0.0.0.0/0"}]})
        findings = assessor.assess_resource(resource)
        ssh_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-4.1"]
        assert ssh_finding[0].status == FindingStatus.FAIL

    def test_sg_ssh_restricted_pass(self, assessor):
        resource = CloudResource("sg-2", "security_group", CloudProvider.AWS, "eu-west-1",
                                 properties={"inbound_rules": [{"port": 22, "source": "10.0.0.0/8"}]})
        findings = assessor.assess_resource(resource)
        ssh_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-4.1"]
        assert ssh_finding[0].status == FindingStatus.PASS

    def test_sg_rdp_open_fail(self, assessor):
        resource = CloudResource("sg-3", "security_group", CloudProvider.AWS, "eu-west-1",
                                 properties={"inbound_rules": [{"port": 3389, "source": "0.0.0.0/0"}]})
        findings = assessor.assess_resource(resource)
        rdp_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-4.2"]
        assert rdp_finding[0].status == FindingStatus.FAIL

    def test_kms_rotation_pass(self, assessor):
        resource = CloudResource("key-1", "kms_key", CloudProvider.AWS, "eu-west-1",
                                 properties={"key_rotation_enabled": True})
        findings = assessor.assess_resource(resource)
        kms_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-5.1"]
        assert kms_finding[0].status == FindingStatus.PASS

    def test_cloudtrail_pass(self, assessor):
        resource = CloudResource("trail-1", "cloudtrail", CloudProvider.AWS, "global",
                                 properties={"cloudtrail_enabled": True, "cloudtrail_multi_region": True})
        findings = assessor.assess_resource(resource)
        ct_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-2.1"]
        assert ct_finding[0].status == FindingStatus.PASS

    def test_cloudtrail_fail_no_multi_region(self, assessor):
        resource = CloudResource("trail-2", "cloudtrail", CloudProvider.AWS, "global",
                                 properties={"cloudtrail_enabled": True, "cloudtrail_multi_region": False})
        findings = assessor.assess_resource(resource)
        ct_finding = [f for f in findings if f.benchmark_id == "CIS-AWS-2.1"]
        assert ct_finding[0].status == FindingStatus.FAIL


# --- PostureAssessor Azure ---

class TestPostureAssessorAzure:
    @pytest.fixture
    def assessor(self):
        return PostureAssessor(SecurityBaseline(CONFIG_PATH))

    def test_defender_enabled_pass(self, assessor):
        resource = CloudResource("sub-1", "subscription", CloudProvider.AZURE, "global",
                                 properties={"defender_enabled": True})
        findings = assessor.assess_resource(resource)
        def_finding = [f for f in findings if f.benchmark_id == "CIS-AZ-2.1"]
        assert def_finding[0].status == FindingStatus.PASS

    def test_nsg_ssh_open_fail(self, assessor):
        resource = CloudResource("nsg-1", "nsg", CloudProvider.AZURE, "uksouth",
                                 properties={"inbound_rules": [{"port": 22, "source": "*"}]})
        findings = assessor.assess_resource(resource)
        nsg_finding = [f for f in findings if f.benchmark_id == "CIS-AZ-3.1"]
        assert nsg_finding[0].status == FindingStatus.FAIL

    def test_keyvault_expiry_fail(self, assessor):
        resource = CloudResource("kv-1", "keyvault", CloudProvider.AZURE, "uksouth",
                                 properties={"secrets": [{"name": "s1", "has_expiry": False}]})
        findings = assessor.assess_resource(resource)
        kv_finding = [f for f in findings if f.benchmark_id == "CIS-AZ-4.1"]
        assert kv_finding[0].status == FindingStatus.FAIL

    def test_keyvault_expiry_pass(self, assessor):
        resource = CloudResource("kv-2", "keyvault", CloudProvider.AZURE, "uksouth",
                                 properties={"secrets": [{"name": "s1", "has_expiry": True}]})
        findings = assessor.assess_resource(resource)
        kv_finding = [f for f in findings if f.benchmark_id == "CIS-AZ-4.1"]
        assert kv_finding[0].status == FindingStatus.PASS


# --- Posture Score & Summary ---

class TestPostureScoring:
    def test_perfect_score(self):
        assessor = PostureAssessor(SecurityBaseline(CONFIG_PATH))
        resource = CloudResource("good-1", "account", CloudProvider.AWS, "global", properties={
            "root_last_used_days_ago": 365, "mfa_enabled": True,
            "cloudtrail_enabled": True, "cloudtrail_multi_region": True,
            "log_file_validation_enabled": True, "access_logging_enabled": True,
            "inbound_rules": [], "key_rotation_enabled": True,
        })
        assessor.assess_resource(resource)
        assert assessor.get_posture_score() == 100.0

    def test_compliance_summary_keys(self):
        assessor = PostureAssessor(SecurityBaseline(CONFIG_PATH))
        resource = CloudResource("r1", "account", CloudProvider.AWS, "global",
                                 properties={"mfa_enabled": False})
        assessor.assess_resource(resource)
        summary = assessor.get_compliance_summary()
        assert "total_checks" in summary
        assert "posture_score" in summary
        assert "critical_failures" in summary

    def test_reset_clears_findings(self):
        assessor = PostureAssessor(SecurityBaseline(CONFIG_PATH))
        resource = CloudResource("r1", "account", CloudProvider.AWS, "global",
                                 properties={"mfa_enabled": False})
        assessor.assess_resource(resource)
        assessor.reset()
        assert len(assessor.findings) == 0

    def test_assess_multiple_resources(self):
        assessor = PostureAssessor(SecurityBaseline(CONFIG_PATH))
        resources = [
            CloudResource("r1", "account", CloudProvider.AWS, "global", properties={"mfa_enabled": True}),
            CloudResource("r2", "account", CloudProvider.AWS, "global", properties={"mfa_enabled": False}),
        ]
        findings = assessor.assess_resources(resources)
        assert len(findings) > 0


# --- ThreatModel ---

class TestThreatModel:
    def test_identify_threat(self):
        tm = ThreatModel()
        t = tm.identify_threat("Spoofing", "Token theft", "API Gateway", 8.0, "Use mTLS")
        assert t.category == "Spoofing"
        assert t.risk_score == 8.0

    def test_invalid_category(self):
        tm = ThreatModel()
        with pytest.raises(ValueError):
            tm.identify_threat("InvalidCat", "desc", "target", 5.0, "fix")

    def test_invalid_risk_score(self):
        tm = ThreatModel()
        with pytest.raises(ValueError):
            tm.identify_threat("Spoofing", "desc", "target", 11.0, "fix")

    def test_high_risk_threats(self):
        tm = ThreatModel()
        tm.identify_threat("Spoofing", "Token theft", "API", 9.0, "mTLS")
        tm.identify_threat("Tampering", "Config change", "S3", 3.0, "Versioning")
        high = tm.get_high_risk_threats(7.0)
        assert len(high) == 1

    def test_risk_summary(self):
        tm = ThreatModel()
        tm.identify_threat("Spoofing", "Token theft", "API", 9.0, "mTLS")
        tm.identify_threat("Tampering", "Config change", "S3", 5.0, "Versioning")
        summary = tm.get_risk_summary()
        assert summary["total"] == 2
        assert summary["average_risk"] == 7.0

    def test_mitigate_threat(self):
        tm = ThreatModel()
        tm.identify_threat("Spoofing", "desc", "target", 5.0, "fix")
        tm.mitigate_threat(0)
        assert tm.threats[0].status == "mitigated"

    def test_add_component(self):
        tm = ThreatModel()
        tm.add_component("API Gateway")
        tm.add_component("API Gateway")  # duplicate
        assert len(tm.architecture_components) == 1


# --- IAMAnalyzer ---

class TestIAMAnalyzer:
    def test_stale_accounts(self):
        analyzer = IAMAnalyzer()
        analyzer.add_entity(IAMAnalyzer.IAMEntity("u1", "user", CloudProvider.AWS, last_used_days=120))
        analyzer.add_entity(IAMAnalyzer.IAMEntity("u2", "user", CloudProvider.AWS, last_used_days=10))
        stale = analyzer.find_stale_accounts(90)
        assert len(stale) == 1

    def test_overprivileged(self):
        analyzer = IAMAnalyzer()
        analyzer.add_entity(IAMAnalyzer.IAMEntity("u1", "user", CloudProvider.AWS, is_admin=True))
        analyzer.add_entity(IAMAnalyzer.IAMEntity("r1", "role", CloudProvider.AWS, is_admin=True))
        over = analyzer.find_overprivileged()
        assert len(over) == 1  # role excluded

    def test_mfa_missing(self):
        analyzer = IAMAnalyzer()
        analyzer.add_entity(IAMAnalyzer.IAMEntity("u1", "user", CloudProvider.AWS, mfa_enabled=False))
        analyzer.add_entity(IAMAnalyzer.IAMEntity("sa1", "service_account", CloudProvider.AWS, mfa_enabled=False))
        no_mfa = analyzer.find_mfa_missing()
        assert len(no_mfa) == 1  # only users

    def test_iam_risk_summary(self):
        analyzer = IAMAnalyzer()
        analyzer.add_entity(IAMAnalyzer.IAMEntity("u1", "user", CloudProvider.AWS,
                                                    last_used_days=200, mfa_enabled=False, is_admin=True))
        summary = analyzer.get_iam_risk_summary()
        assert summary["stale_accounts"] == 1
        assert summary["overprivileged_accounts"] == 1
        assert summary["missing_mfa"] == 1
        assert summary["risk_score"] > 0
