"""
Compliance Framework Mapping Engine

Maps security controls across NIST 800-53, ISO 27001, and CIS Benchmarks.
Tracks control implementation status, generates compliance reports, and identifies gaps.
"""
from __future__ import annotations
import yaml
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from pathlib import Path


class ControlStatus(Enum):
    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    NOT_IMPLEMENTED = "not_implemented"
    NOT_APPLICABLE = "not_applicable"
    PLANNED = "planned"


class Framework(Enum):
    NIST_800_53 = "nist_800_53"
    ISO_27001 = "iso_27001"
    CIS_CONTROLS = "cis_controls"


@dataclass
class Control:
    """Represents a single compliance control."""
    control_id: str
    framework: Framework
    title: str
    description: str = ""
    family: str = ""
    status: ControlStatus = ControlStatus.NOT_IMPLEMENTED
    evidence: list[str] = field(default_factory=list)
    owner: str = ""
    cloud_services: dict = field(default_factory=dict)


@dataclass
class ControlMapping:
    """Maps a control across multiple frameworks."""
    nist_id: str | None = None
    iso_id: str | None = None
    cis_id: str | None = None
    description: str = ""


@dataclass
class ComplianceGap:
    """Identifies a compliance gap."""
    control_id: str
    framework: Framework
    title: str
    current_status: ControlStatus
    required_status: ControlStatus = ControlStatus.IMPLEMENTED
    remediation_plan: str = ""
    priority: str = "MEDIUM"


class ComplianceFrameworkEngine:
    """Manages compliance frameworks and control mappings."""

    def __init__(self, config_path: str | Path | None = None):
        self.controls: dict[str, Control] = {}  # keyed by control_id
        self.mappings: list[ControlMapping] = []
        self.frameworks: dict[str, dict] = {}
        if config_path:
            self.load_config(config_path)

    def load_config(self, config_path: str | Path) -> None:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)

        # Load NIST 800-53 controls
        nist_data = data.get("frameworks", {}).get("nist_800_53", {})
        for family_data in nist_data.get("families", []):
            for ctrl in family_data.get("controls", []):
                control = Control(
                    control_id=ctrl["id"],
                    framework=Framework.NIST_800_53,
                    title=ctrl["title"],
                    description=ctrl.get("description", ""),
                    family=family_data["name"],
                    cloud_services=ctrl.get("cloud_services", {}),
                )
                self.controls[ctrl["id"]] = control

        # Load ISO 27001 controls
        iso_data = data.get("frameworks", {}).get("iso_27001", {})
        for domain_data in iso_data.get("domains", []):
            for ctrl in domain_data.get("controls", []):
                control = Control(
                    control_id=ctrl["id"],
                    framework=Framework.ISO_27001,
                    title=ctrl["title"],
                    family=domain_data["name"],
                )
                self.controls[ctrl["id"]] = control

        # Load CIS Controls
        cis_data = data.get("frameworks", {}).get("cis_controls", {})
        for ctrl in cis_data.get("controls", []):
            control = Control(
                control_id=ctrl["id"],
                framework=Framework.CIS_CONTROLS,
                title=ctrl["title"],
            )
            self.controls[ctrl["id"]] = control

        # Load cross-mappings
        for mapping_data in data.get("cross_mappings", []):
            mapping = ControlMapping(
                nist_id=mapping_data.get("nist"),
                iso_id=mapping_data.get("iso27001"),
                cis_id=mapping_data.get("cis"),
                description=mapping_data.get("description", ""),
            )
            self.mappings.append(mapping)

    def add_control(self, control: Control) -> None:
        self.controls[control.control_id] = control

    def get_control(self, control_id: str) -> Control | None:
        return self.controls.get(control_id)

    def update_control_status(
        self, control_id: str, status: ControlStatus, evidence: list[str] | None = None
    ) -> bool:
        control = self.controls.get(control_id)
        if control is None:
            return False
        control.status = status
        if evidence:
            control.evidence.extend(evidence)
        return True

    def get_controls_by_framework(self, framework: Framework) -> list[Control]:
        return [c for c in self.controls.values() if c.framework == framework]

    def get_controls_by_status(self, status: ControlStatus) -> list[Control]:
        return [c for c in self.controls.values() if c.status == status]

    def get_controls_by_family(self, family: str) -> list[Control]:
        return [c for c in self.controls.values() if c.family == family]

    def get_mapped_controls(self, control_id: str) -> list[str]:
        """Find all controls mapped to the given control across frameworks."""
        mapped = []
        for mapping in self.mappings:
            ids = [mapping.nist_id, mapping.iso_id, mapping.cis_id]
            if control_id in ids:
                mapped.extend(cid for cid in ids if cid and cid != control_id)
        return mapped

    def get_compliance_report(self, framework: Framework | None = None) -> dict:
        """Generate a compliance report for a specific framework or all."""
        if framework:
            controls = self.get_controls_by_framework(framework)
        else:
            controls = list(self.controls.values())

        total = len(controls)
        if total == 0:
            return {"total": 0, "implemented": 0, "compliance_pct": 0.0}

        by_status = {}
        for status in ControlStatus:
            count = sum(1 for c in controls if c.status == status)
            by_status[status.value] = count

        implemented = by_status.get("implemented", 0)
        partial = by_status.get("partially_implemented", 0)
        na = by_status.get("not_applicable", 0)
        applicable = total - na

        compliance_pct = 0.0
        if applicable > 0:
            compliance_pct = round(((implemented + partial * 0.5) / applicable) * 100, 2)

        return {
            "total_controls": total,
            "by_status": by_status,
            "applicable_controls": applicable,
            "compliance_pct": compliance_pct,
            "framework": framework.value if framework else "all",
        }

    def identify_gaps(self, framework: Framework | None = None) -> list[ComplianceGap]:
        """Identify controls that are not fully implemented."""
        if framework:
            controls = self.get_controls_by_framework(framework)
        else:
            controls = list(self.controls.values())

        gaps = []
        for control in controls:
            if control.status in (ControlStatus.NOT_IMPLEMENTED, ControlStatus.PARTIALLY_IMPLEMENTED, ControlStatus.PLANNED):
                priority = "HIGH" if control.status == ControlStatus.NOT_IMPLEMENTED else "MEDIUM"
                gap = ComplianceGap(
                    control_id=control.control_id,
                    framework=control.framework,
                    title=control.title,
                    current_status=control.status,
                    priority=priority,
                )
                gaps.append(gap)
        return gaps

    def get_gap_summary(self, framework: Framework | None = None) -> dict:
        gaps = self.identify_gaps(framework)
        return {
            "total_gaps": len(gaps),
            "high_priority": sum(1 for g in gaps if g.priority == "HIGH"),
            "medium_priority": sum(1 for g in gaps if g.priority == "MEDIUM"),
            "by_framework": self._group_gaps_by_framework(gaps),
        }

    def _group_gaps_by_framework(self, gaps: list[ComplianceGap]) -> dict:
        grouped: dict[str, int] = {}
        for gap in gaps:
            key = gap.framework.value
            grouped[key] = grouped.get(key, 0) + 1
        return grouped

    def add_mapping(self, mapping: ControlMapping) -> None:
        self.mappings.append(mapping)

    def get_cross_framework_coverage(self) -> dict:
        """Analyze how well controls are mapped across frameworks."""
        nist_controls = self.get_controls_by_framework(Framework.NIST_800_53)
        iso_controls = self.get_controls_by_framework(Framework.ISO_27001)
        cis_controls = self.get_controls_by_framework(Framework.CIS_CONTROLS)

        nist_mapped = set()
        iso_mapped = set()
        cis_mapped = set()
        for m in self.mappings:
            if m.nist_id:
                nist_mapped.add(m.nist_id)
            if m.iso_id:
                iso_mapped.add(m.iso_id)
            if m.cis_id:
                cis_mapped.add(m.cis_id)

        return {
            "nist_800_53": {
                "total": len(nist_controls),
                "mapped": len(nist_mapped),
                "unmapped": len(nist_controls) - len(nist_mapped),
            },
            "iso_27001": {
                "total": len(iso_controls),
                "mapped": len(iso_mapped),
                "unmapped": len(iso_controls) - len(iso_mapped),
            },
            "cis_controls": {
                "total": len(cis_controls),
                "mapped": len(cis_mapped),
                "unmapped": len(cis_controls) - len(cis_mapped),
            },
            "total_mappings": len(self.mappings),
        }


class EvidenceCollector:
    """Manages compliance evidence collection and tracking."""

    @dataclass
    class EvidenceItem:
        evidence_id: str
        control_id: str
        description: str
        source: str  # e.g., "AWS Config", "Azure Policy", "manual"
        collected_date: str
        valid: bool = True

    def __init__(self):
        self.evidence: list[EvidenceCollector.EvidenceItem] = []

    def add_evidence(self, item: EvidenceItem) -> None:
        self.evidence.append(item)

    def get_evidence_for_control(self, control_id: str) -> list[EvidenceItem]:
        return [e for e in self.evidence if e.control_id == control_id]

    def get_controls_without_evidence(self, control_ids: list[str]) -> list[str]:
        controls_with_evidence = {e.control_id for e in self.evidence if e.valid}
        return [cid for cid in control_ids if cid not in controls_with_evidence]

    def get_evidence_summary(self) -> dict:
        total = len(self.evidence)
        valid = sum(1 for e in self.evidence if e.valid)
        by_source: dict[str, int] = {}
        for e in self.evidence:
            by_source[e.source] = by_source.get(e.source, 0) + 1
        return {
            "total_evidence": total,
            "valid": valid,
            "invalid": total - valid,
            "by_source": by_source,
        }

    def invalidate_evidence(self, evidence_id: str) -> bool:
        for e in self.evidence:
            if e.evidence_id == evidence_id:
                e.valid = False
                return True
        return False


class AuditReportGenerator:
    """Generates audit-ready compliance reports."""

    def __init__(self, engine: ComplianceFrameworkEngine, evidence: EvidenceCollector):
        self.engine = engine
        self.evidence = evidence

    def generate_report(self, framework: Framework) -> dict:
        controls = self.engine.get_controls_by_framework(framework)
        compliance = self.engine.get_compliance_report(framework)
        gaps = self.engine.identify_gaps(framework)

        control_details = []
        for control in controls:
            ctrl_evidence = self.evidence.get_evidence_for_control(control.control_id)
            control_details.append({
                "control_id": control.control_id,
                "title": control.title,
                "family": control.family,
                "status": control.status.value,
                "evidence_count": len(ctrl_evidence),
                "has_valid_evidence": any(e.valid for e in ctrl_evidence),
            })

        return {
            "framework": framework.value,
            "summary": compliance,
            "gaps": [
                {"control_id": g.control_id, "title": g.title, "priority": g.priority, "status": g.current_status.value}
                for g in gaps
            ],
            "controls": control_details,
            "evidence_summary": self.evidence.get_evidence_summary(),
        }

    def generate_executive_summary(self) -> dict:
        reports = {}
        for fw in Framework:
            reports[fw.value] = self.engine.get_compliance_report(fw)
        total_gaps = len(self.engine.identify_gaps())
        return {
            "frameworks": reports,
            "total_gaps": total_gaps,
            "evidence_summary": self.evidence.get_evidence_summary(),
            "cross_framework_coverage": self.engine.get_cross_framework_coverage(),
        }
