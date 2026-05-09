"""
config_validator.py — Security validation for configuration files.

Validates rules.json integrity and prevents tampering that could disable detection.
"""

import hashlib
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class ConfigValidator:
    """
    Validates configuration files for security and integrity.
    
    Features:
    - Schema validation
    - Integrity checks (hash verification)
    - Security checks (e.g., all rules disabled)
    - Required fields validation
    """
    
    def __init__(self):
        self._expected_hash: Optional[str] = None
        
    def validate_rules(
        self,
        rules_path: str,
        strict: bool = True,
    ) -> tuple[bool, Optional[str]]:
        """
        Validate rules.json file.
        
        Args:
            rules_path: Path to rules.json
            strict: If True, enforce security checks
            
        Returns:
            (is_valid, error_message)
        """
        rules_file = Path(rules_path)
        
        # Check file exists
        if not rules_file.exists():
            return False, f"Rules file not found: {rules_path}"
            
        # Check file is readable
        try:
            with open(rules_file, "r", encoding="utf-8") as fh:
                content = fh.read()
                rules = json.loads(content)
        except json.JSONDecodeError as e:
            return False, f"Invalid JSON in rules file: {e}"
        except Exception as e:
            return False, f"Error reading rules file: {e}"
            
        # Validate structure
        if not isinstance(rules, list):
            return False, "Rules file must be a JSON array"
            
        # Validate each rule
        enabled_count = 0
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                return False, f"Rule {i} is not an object"
                
            # Required fields
            required_fields = ["rule_id", "name", "conditions"]
            for field in required_fields:
                if field not in rule:
                    return False, f"Rule {i} missing required field: {field}"
                    
            # Validate rule_id format
            rule_id = rule.get("rule_id", "")
            if not rule_id or not isinstance(rule_id, str):
                return False, f"Rule {i} has invalid rule_id"
                
            # Validate conditions
            conditions = rule.get("conditions", [])
            if not isinstance(conditions, list) or len(conditions) == 0:
                return False, f"Rule {i} must have at least one condition"
                
            for j, cond in enumerate(conditions):
                if not isinstance(cond, dict):
                    return False, f"Rule {i}, condition {j} is not an object"
                if "indicator" not in cond:
                    return False, f"Rule {i}, condition {j} missing 'indicator' field"
                    
            # Count enabled rules
            if rule.get("enabled", True):
                enabled_count += 1
                
        # Security check: ensure at least some rules are enabled
        if strict and enabled_count == 0:
            return False, "SECURITY ALERT: All rules are disabled! Detection is compromised."
            
        # Warn if too few rules enabled
        if strict and enabled_count < len(rules) * 0.5:
            logger.warning(
                f"Only {enabled_count}/{len(rules)} rules are enabled. "
                "This may indicate tampering."
            )
            
        return True, None
        
    def validate_mitre(
        self,
        mitre_path: str,
    ) -> tuple[bool, Optional[str]]:
        """
        Validate mitre.json file.
        
        Args:
            mitre_path: Path to mitre.json
            
        Returns:
            (is_valid, error_message)
        """
        mitre_file = Path(mitre_path)
        
        if not mitre_file.exists():
            return False, f"MITRE file not found: {mitre_path}"
            
        try:
            with open(mitre_file, "r", encoding="utf-8") as fh:
                mitre_data = json.load(fh)
        except json.JSONDecodeError as e:
            return False, f"Invalid JSON in MITRE file: {e}"
        except Exception as e:
            return False, f"Error reading MITRE file: {e}"
            
        # Validate structure
        if not isinstance(mitre_data, dict):
            return False, "MITRE file must be a JSON object"
            
        if "techniques" not in mitre_data:
            return False, "MITRE file missing 'techniques' field"
            
        techniques = mitre_data.get("techniques", {})
        if not isinstance(techniques, dict):
            return False, "MITRE 'techniques' must be an object"
            
        # Validate technique structure
        for tech_id, tech_data in techniques.items():
            if not isinstance(tech_data, dict):
                return False, f"Technique {tech_id} is not an object"
                
            required_fields = ["name", "tactic"]
            for field in required_fields:
                if field not in tech_data:
                    return False, f"Technique {tech_id} missing required field: {field}"
                    
        return True, None
        
    def calculate_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of a file."""
        with open(file_path, "rb") as fh:
            content = fh.read()
            return hashlib.sha256(content).hexdigest()
            
    def verify_integrity(
        self,
        file_path: str,
        expected_hash: Optional[str] = None,
    ) -> tuple[bool, Optional[str]]:
        """
        Verify file integrity using hash.
        
        Args:
            file_path: Path to file
            expected_hash: Expected SHA-256 hash (optional)
            
        Returns:
            (is_valid, error_message)
        """
        if expected_hash:
            actual_hash = self.calculate_hash(file_path)
            if actual_hash != expected_hash:
                return False, f"File integrity check failed. Hash mismatch."
            return True, None
        return True, None
