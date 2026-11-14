import yaml
import logging

logger = logging.getLogger(__name__)

# Root-level mandatory Sigma fields
ROOT_SIGMA_FIELDS = ["title", "logsource", "detection", "level"]

class RuleValidator:
    @staticmethod
    def validate_sigma_yaml(yaml_content: str) -> tuple[bool, str]:
        """Validates that a string is valid YAML and conforms to standard Sigma schema."""
        try:
            parsed = yaml.safe_load(yaml_content)
            if not isinstance(parsed, dict):
                return False, "Rule root must be a YAML mapping/object."
            
            missing_root = [f for f in ROOT_SIGMA_FIELDS if f not in parsed]
            if missing_root:
                return False, f"Missing required root Sigma fields: {', '.join(missing_root)}"
            
            detection = parsed.get("detection")
            if not isinstance(detection, dict):
                return False, "'detection' section must be a dictionary."
                
            if "condition" not in detection:
                return False, "Sigma detection section must contain a 'condition' field."
                
            return True, "Valid Sigma rule."
        except yaml.YAMLError as e:
            return False, f"YAML parsing syntax error: {str(e)}"
        except Exception as e:
            return False, f"Validation error: {str(e)}"
