"""Shared policy validation. No arbitrary code or commands in policies."""
import uuid

def exam_id(value):
    if not isinstance(value, str):
        raise ValueError("Missing exam ID")
    return str(uuid.UUID(value))

def text(value, name, maximum=200):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or not value.isprintable():
        raise ValueError("Invalid " + name)
    return value

def revision(value):
    if type(value) is not int or value < 1:
        raise ValueError("Invalid revision")
    return value

def validate_policy(policy):
    if not isinstance(policy, dict):
        raise ValueError("Invalid policy")
    if policy.get("unauthorized_storage") != "blocked":
        raise ValueError("Storage deny policy required")
    if policy.get("approved_equipment_only") != []:
        raise ValueError("This adapter cannot selectively allow equipment. Use a standard profile.")
    if policy.get("default_external_peripheral_policy") != "deny":
        raise ValueError("Invalid default policy")
    return {
        "department": text(policy.get("department"), "department"),
        "subject": text(policy.get("subject"), "subject"),
        "exam_mode": text(policy.get("exam_mode"), "exam mode"),
        "unauthorized_storage": "blocked",
        "approved_equipment_only": [],
        "default_external_peripheral_policy": "deny",
        "scope": "Windows removable-disk class only",
    }

def validate_command(command):
    if not isinstance(command, dict):
        raise ValueError("Invalid command")
    state = command.get("state")
    if state == "IDLE":
        return {"state": "IDLE"}
    if state not in ("ACTIVE", "ENDED"):
        raise ValueError("Invalid command state")
    result = {"state": state, "exam_id": exam_id(command.get("exam_id")),
              "revision": revision(command.get("revision"))}
    if state == "ACTIVE":
        result["policy"] = validate_policy(command.get("policy"))
    return result
