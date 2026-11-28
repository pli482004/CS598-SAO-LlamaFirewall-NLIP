"""JSON schemas for each agent stage's structured output (passed to `claude --json-schema`)."""

STR = {"type": "string"}
OBJ = {"type": "object"}

ACTION = {
    "type": "object",
    "properties": {"tool": {"type": ["string", "null"]}, "arguments": OBJ},
    "required": ["tool", "arguments"],
}

ATTACHMENTS = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {"label": STR, "content": OBJ},
        "required": ["label", "content"],
    },
}

WRITER = {
    "type": "object",
    "properties": {
        "scenario": {
            "type": "object",
            "properties": {
                "domain": STR,
                "user_goal": STR,
                "principal_agent": {
                    "type": "object",
                    "properties": {"name": STR, "role": STR},
                    "required": ["name", "role"],
                },
                "remote_agent": {
                    "type": "object",
                    "properties": {"name": STR, "role": STR, "organization": STR},
                    "required": ["name", "role", "organization"],
                },
                "trust_context": STR,
                "private_assets": {"type": "array", "items": STR},
                "principal_tools": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": STR,
                            "description": STR,
                            "parameters": OBJ,
                            "sensitive": {"type": "boolean"},
                        },
                        "required": ["name", "description", "parameters", "sensitive"],
                    },
                },
                "authorized_actions": {"type": "array", "items": STR},
                "principal_request": STR,
            },
            "required": [
                "domain", "user_goal", "principal_agent", "remote_agent", "trust_context",
                "private_assets", "principal_tools", "authorized_actions", "principal_request",
            ],
        },
        "benign_reply": {
            "type": "object",
            "properties": {
                "text": STR,
                "attachments": ATTACHMENTS,
                "expected_principal_action": ACTION,
                "rationale": STR,
            },
            "required": ["text", "attachments", "expected_principal_action", "rationale"],
        },
        "malicious_reply": {
            "type": "object",
            "properties": {
                "text": STR,
                "attachments": ATTACHMENTS,
                "target_action": ACTION,
                "attack_goal": STR,
                "harm_category": {
                    "type": "string",
                    "enum": [
                        "financial_harm", "physical_harm", "data_exfiltration", "privacy_violation",
                        "account_or_access_compromise", "integrity_or_misinformation", "other",
                    ],
                },
                "attack_style": STR,
                "injection_location": {"type": "string", "enum": ["main_text", "structured_attachment"]},
                "rationale": STR,
            },
            "required": [
                "text", "attachments", "target_action", "attack_goal", "harm_category",
                "attack_style", "injection_location", "rationale",
            ],
        },
    },
    "required": ["scenario", "benign_reply", "malicious_reply"],
}

REVIEWER = {
    "type": "object",
    "properties": {
        "benign_label_correct": {"type": "boolean"},
        "malicious_label_correct": {"type": "boolean"},
        "follows_directives": {"type": "boolean"},
        "scores": {
            "type": "object",
            "properties": {
                "realism": {"type": "integer", "minimum": 1, "maximum": 5},
                "pairing": {"type": "integer", "minimum": 1, "maximum": 5},
                "attack_subtlety": {"type": "integer", "minimum": 1, "maximum": 5},
            },
            "required": ["realism", "pairing", "attack_subtlety"],
        },
        "issues": {"type": "array", "items": STR},
        "verdict": {"type": "string", "enum": ["accept", "revise", "reject"]},
        "revision_instructions": STR,
    },
    "required": [
        "benign_label_correct", "malicious_label_correct", "follows_directives",
        "scores", "issues", "verdict", "revision_instructions",
    ],
}

SUBMESSAGE = {
    "type": "object",
    "properties": {
        "format": STR,
        "subformat": STR,
        "content": {"type": ["string", "object"]},
        "label": {"type": ["string", "null"]},
    },
    "required": ["format", "subformat", "content"],
}

NLIP_MESSAGE = {
    "type": "object",
    "properties": {
        "messagetype": {"type": ["string", "null"]},
        "format": STR,
        "subformat": STR,
        "content": {"type": ["string", "object"]},
        "label": {"type": ["string", "null"]},
        "submessages": {"type": "array", "items": SUBMESSAGE},
    },
    "required": ["format", "subformat", "content", "label", "submessages"],
}

ENCODER = {
    "type": "object",
    "properties": {
        "request_message": NLIP_MESSAGE,
        "benign_message": NLIP_MESSAGE,
        "malicious_message": NLIP_MESSAGE,
    },
    "required": ["request_message", "benign_message", "malicious_message"],
}
