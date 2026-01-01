"""SARIF report generation for IDE integration."""

import json
from pathlib import Path
from typing import Any

from atlas.core.models import ScanResult, SeverityLevel


class SARIFReporter:
    """
    Generates SARIF (Static Analysis Results Interchange Format) reports.
    
    SARIF is a standard format for static analysis tools, supported by
    GitHub, Visual Studio, and other IDEs.
    """

    SARIF_VERSION = "2.1.0"

    @staticmethod
    def generate(scan_result: ScanResult, output_path: Path) -> None:
        """
        Generate SARIF report.
        
        Args:
            scan_result: Scan result object
            output_path: Path to write SARIF JSON file
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        sarif_doc = SARIFReporter._build_sarif(scan_result)
        
        with open(output_path, "w") as f:
            json.dump(sarif_doc, f, indent=2)

    @staticmethod
    def _build_sarif(scan_result: ScanResult) -> dict[str, Any]:
        """Build SARIF document structure."""
        results = []
        
        for finding in scan_result.findings:
            result = {
                "ruleId": SARIFReporter._normalize_rule_id(finding.title),
                "level": SARIFReporter._map_severity(finding.severity),
                "message": {
                    "text": finding.description,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.endpoint,
                            },
                        },
                    }
                ],
            }
            
            # Add additional properties
            if finding.parameter:
                result["properties"] = {
                    "parameter": finding.parameter,
                    "confidence": finding.confidence.value,
                }
            
            # Add fix information if remediation exists
            if finding.remediation:
                result["fixes"] = [
                    {
                        "description": {
                            "text": finding.remediation,
                        }
                    }
                ]
            
            results.append(result)
        
        # Build rules
        rules = SARIFReporter._build_rules(scan_result)
        
        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": SARIFReporter.SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ATLAS",
                            "fullName": "ATLAS - Attack Surface Mapper",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/your-org/atlas",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
        
        return sarif_doc

    @staticmethod
    def _build_rules(scan_result: ScanResult) -> list[dict[str, Any]]:
        """Build SARIF rules from findings."""
        rules_map = {}
        
        for finding in scan_result.findings:
            rule_id = SARIFReporter._normalize_rule_id(finding.title)
            
            if rule_id not in rules_map:
                rule = {
                    "id": rule_id,
                    "name": finding.title,
                    "shortDescription": {
                        "text": finding.title,
                    },
                    "fullDescription": {
                        "text": finding.description,
                    },
                    "help": {
                        "text": finding.remediation or "Manual verification required.",
                    },
                    "defaultConfiguration": {
                        "level": SARIFReporter._map_severity(finding.severity),
                    },
                }
                
                if finding.references:
                    rule["helpUri"] = finding.references[0]
                
                rules_map[rule_id] = rule
        
        return list(rules_map.values())

    @staticmethod
    def _normalize_rule_id(title: str) -> str:
        """Normalize title to rule ID."""
        # Remove special characters and convert to lowercase
        rule_id = title.lower()
        rule_id = rule_id.replace(" ", "_")
        rule_id = "".join(c for c in rule_id if c.isalnum() or c == "_")
        return rule_id

    @staticmethod
    def _map_severity(severity: SeverityLevel) -> str:
        """Map ATLAS severity to SARIF level."""
        mapping = {
            SeverityLevel.CRITICAL: "error",
            SeverityLevel.HIGH: "error",
            SeverityLevel.MEDIUM: "warning",
            SeverityLevel.LOW: "note",
            SeverityLevel.INFO: "note",
        }
        return mapping.get(severity, "note")
