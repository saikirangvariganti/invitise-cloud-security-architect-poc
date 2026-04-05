"""Tests for compliance_framework module."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.compliance_framework import (
    AuditReportGenerator, ComplianceFrameworkEngine, ComplianceGap, Control,
    ControlMapping, ControlStatus, EvidenceCollector, Framework,
)

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "compliance_mappings.yaml")


class TestComplianceFrameworkEngine:
    @pytest.fixture
    def engine(self):
        return ComplianceFrameworkEngine(CONFIG_PATH)

    def test_load_nist_controls(self, engine):
        nist = engine.get_controls_by_framework(Framework.NIST_800_53)
        assert len(nist) > 0

    def test_load_iso_controls(self, engine):
        iso = engine.get_controls_by_framework(Framework.ISO_27001)
        assert len(iso) > 0

    def test_load_cis_controls(self, engine):
        cis = engine.get_controls_by_framework(Framework.CIS_CONTROLS)
        assert len(cis) > 0

    def test_get_control(self, engine):
        ctrl = engine.get_control("AC-2")
        assert ctrl is not None
        assert ctrl.title == "Account Management"

    def test_get_control_not_found(self, engine):
        assert engine.get_control("NONEXISTENT") is None

    def test_update_control_status(self, engine):
        result = engine.update_control_status("AC-2", ControlStatus.IMPLEMENTED, ["aws-config-rule"])
        assert result is True
        ctrl = engine.get_control("AC-2")
        assert ctrl.status == ControlStatus.IMPLEMENTED
        assert "aws-config-rule" in ctrl.evidence

    def test_update_nonexistent_control(self, engine):
        assert engine.update_control_status("NOPE", ControlStatus.IMPLEMENTED) is False

    def test_get_controls_by_family(self, engine):
        ac = engine.get_controls_by_family("Access Control")
        assert len(ac) > 0

    def test_get_mapped_controls(self, engine):
        mapped = engine.get_mapped_controls("AC-2")
        assert "A.5.15" in mapped or "CIS-5" in mapped

    def test_compliance_report_nist(self, engine):
        report = engine.get_compliance_report(Framework.NIST_800_53)
        assert "total_controls" in report
        assert "compliance_pct" in report

    def test_compliance_report_all(self, engine):
        report = engine.get_compliance_report()
        assert report["framework"] == "all"

    def test_identify_gaps(self, engine):
        gaps = engine.identify_gaps()
        assert len(gaps) > 0  # all controls start as NOT_IMPLEMENTED

    def test_identify_gaps_after_implementation(self, engine):
        for ctrl in engine.get_controls_by_framework(Framework.NIST_800_53):
            engine.update_control_status(ctrl.control_id, ControlStatus.IMPLEMENTED)
        gaps = engine.identify_gaps(Framework.NIST_800_53)
        assert len(gaps) == 0

    def test_gap_summary(self, engine):
        summary = engine.get_gap_summary()
        assert summary["total_gaps"] > 0
        assert "high_priority" in summary

    def test_cross_framework_coverage(self, engine):
        coverage = engine.get_cross_framework_coverage()
        assert "nist_800_53" in coverage
        assert "total_mappings" in coverage

    def test_add_control(self, engine):
        ctrl = Control("CUSTOM-1", Framework.NIST_800_53, "Custom Control")
        engine.add_control(ctrl)
        assert engine.get_control("CUSTOM-1") is not None

    def test_add_mapping(self, engine):
        m = ControlMapping(nist_id="AC-2", iso_id="A.5.15", cis_id="CIS-5", description="test")
        initial = len(engine.mappings)
        engine.add_mapping(m)
        assert len(engine.mappings) == initial + 1


class TestEvidenceCollector:
    def test_add_and_get_evidence(self):
        ec = EvidenceCollector()
        ec.add_evidence(EvidenceCollector.EvidenceItem("e1", "AC-2", "IAM review", "manual", "2026-04-01"))
        evs = ec.get_evidence_for_control("AC-2")
        assert len(evs) == 1

    def test_controls_without_evidence(self):
        ec = EvidenceCollector()
        ec.add_evidence(EvidenceCollector.EvidenceItem("e1", "AC-2", "review", "manual", "2026-04-01"))
        missing = ec.get_controls_without_evidence(["AC-2", "AC-6", "AU-2"])
        assert "AC-6" in missing
        assert "AC-2" not in missing

    def test_invalidate_evidence(self):
        ec = EvidenceCollector()
        ec.add_evidence(EvidenceCollector.EvidenceItem("e1", "AC-2", "review", "manual", "2026-04-01"))
        assert ec.invalidate_evidence("e1") is True
        summary = ec.get_evidence_summary()
        assert summary["invalid"] == 1

    def test_invalidate_nonexistent(self):
        ec = EvidenceCollector()
        assert ec.invalidate_evidence("nope") is False

    def test_evidence_summary(self):
        ec = EvidenceCollector()
        ec.add_evidence(EvidenceCollector.EvidenceItem("e1", "AC-2", "r1", "AWS Config", "2026-04-01"))
        ec.add_evidence(EvidenceCollector.EvidenceItem("e2", "AU-2", "r2", "manual", "2026-04-01"))
        summary = ec.get_evidence_summary()
        assert summary["total_evidence"] == 2
        assert "AWS Config" in summary["by_source"]


class TestAuditReportGenerator:
    def test_generate_report(self):
        engine = ComplianceFrameworkEngine(CONFIG_PATH)
        ec = EvidenceCollector()
        ec.add_evidence(EvidenceCollector.EvidenceItem("e1", "AC-2", "review", "manual", "2026-04-01"))
        gen = AuditReportGenerator(engine, ec)
        report = gen.generate_report(Framework.NIST_800_53)
        assert "summary" in report
        assert "gaps" in report
        assert "controls" in report

    def test_executive_summary(self):
        engine = ComplianceFrameworkEngine(CONFIG_PATH)
        ec = EvidenceCollector()
        gen = AuditReportGenerator(engine, ec)
        summary = gen.generate_executive_summary()
        assert "frameworks" in summary
        assert "total_gaps" in summary
        assert "cross_framework_coverage" in summary
