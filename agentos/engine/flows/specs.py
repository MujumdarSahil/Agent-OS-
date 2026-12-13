"""Node specifications, sink argument rules, and built-in spike node specs.

NodeSpecs define the interface contract, schemas, side-effect classifications,
and per-argument sink policies.
"""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field

from agentos.engine.flows.extraction import CONFIG_SCHEMA as _EXTRACTION_CONFIG_SCHEMA
from agentos.engine.flows.extraction import VALIDATOR_CONFIG_SCHEMA as _VALIDATOR_CONFIG_SCHEMA


class SideEffectClass(str, Enum):
    NONE = "none"
    READ = "read"
    WRITE = "write"
    EXTERNAL_SEND = "external_send"
    DESTRUCTIVE = "destructive"


class SinkArgumentRule(BaseModel):
    """Integrity and authorization rules for a specific sink argument."""

    required_integrity: str = "trusted"  # "trusted" | "untrusted"
    allowlist_name: str | None = None  # name of allowlist in SecurityPolicy
    condition: str | None = None  # e.g. "body_internal_recipients_only"
    # 5.7a F01: check the argument only when the call actually carries it (pinned, mapped on an inbound edge, or
    # an entrypoint run input). Arguments reach a sink only that way, so an absent one carries no data. Default
    # False keeps the older rules (to/body/...) judged by the inbound label even when absent.
    only_when_present: bool = False


class NodeSpec(BaseModel):
    """Specification defining node schemas, side effects, and sink contracts."""

    type: str
    config_schema: dict[str, Any] = Field(default_factory=dict)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    side_effect: SideEffectClass = SideEffectClass.NONE
    idempotent: bool = False
    timeout_seconds: float | None = None
    sink_rules: dict[str, SinkArgumentRule] = Field(default_factory=dict)
    # 3.3: the argument that names where a send goes (email: "to"; Slack: "channel"); conditional rules read it
    recipient_arg: str = "to"
    # Constrained output fields that a validator is soundly allowed to declassify
    constrained_fields: list[str] = Field(
        default_factory=lambda: ["enum", "bool", "bounded_number", "allowlist_match"]
    )


# ---------------------------------------------------------------------------
# Built-in Spike Node Specs
# ---------------------------------------------------------------------------

WEBHOOK_TRIGGER_SPEC = NodeSpec(
    type="webhook_trigger",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "path": {"type": "string"},
            # 2.4d: example input that pre-fills the Run dialog (UI only; never used at runtime)
            "sample_input": {"type": "object"},
        },
    },
    input_schema={},
    output_schema={
        "type": "object",
        "properties": {
            "payload": {"type": "object"},
            "headers": {"type": "object"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

MANUAL_TRIGGER_SPEC = NodeSpec(
    type="manual_trigger",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "description": {"type": "string"},
            # 2.4d: example input that pre-fills the Run dialog (UI only; never used at runtime)
            "sample_input": {"type": "object"},
        },
    },
    input_schema={},
    output_schema={
        "type": "object",
        "properties": {
            "payload": {"type": "object"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

# 5.1 (D7): Gmail / Outlook inbox trigger through an OAuth "read" connection. Each message starts one run; its
# payload is UNTRUSTED (attacker-controlled content) with the confidentiality pinned here (the connection's level at
# design time; the runtime label is the join with the connection's current level, so never lower).
INBOX_TRIGGER_SPEC = NodeSpec(
    type="inbox_trigger",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["connection"],
        "properties": {
            "connection": {"type": "string", "pattern": "^conn_[a-f0-9]{16}$"},
            "confidentiality": {"type": "string", "enum": ["public", "internal", "confidential", "secret"]},
            "max_attachment_mb": {"type": "number", "minimum": 0, "maximum": 10},
            "sample_input": {"type": "object"},
        },
    },
    input_schema={},
    output_schema={
        "type": "object",
        "properties": {
            "payload": {"type": "object"},
            "headers": {"type": "object"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

LLM_NODE_SPEC = NodeSpec(
    type="llm",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "model": {"type": "string"},
            "system_prompt": {"type": "string"},
            "temperature": {"type": "number"},
            # 5.3: provenance of a pack/skill prompt template (text materialised in system_prompt; third-party)
            "template_id": {"type": "string", "maxLength": 200},
        },
    },
    input_schema={
        "type": "object",
        "properties": {
            "prompt": {"type": "string"},
            "context": {"type": "string"},
        },
    },
    output_schema={
        "type": "object",
        "properties": {
            "completion": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

AGENT_NODE_SPEC = NodeSpec(
    type="agent",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "role": {"type": "string"},
            "goal": {"type": "string"},
            "backstory": {"type": "string"},
            "tools": {"type": "array", "items": {"type": "string"}},
            "verbose": {"type": "boolean"},
            "llm": {"type": "string"},
            # Per-node model choice (2.3): must belong to an enabled provider (checked on save/publish).
            "model": {"type": "string"},
            # 5.3: provenance of a pack/skill prompt template (text materialised in backstory; third-party)
            "template_id": {"type": "string", "maxLength": 200},
            # Hardened constraints: MUST be boolean const False if passed
            "cache": {"type": "boolean", "const": False},
            "allow_delegation": {"type": "boolean", "const": False},
            "allow_code_execution": {"type": "boolean", "const": False},
        },
    },
    input_schema={
        "type": "object",
        "properties": {
            "task": {"type": "string"},
            "context": {"type": "string"},
        },
    },
    output_schema={
        "type": "object",
        "properties": {
            "output": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

TOOL_NODE_SPEC = NodeSpec(
    type="tool",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "tool_name": {"type": "string"},
        },
    },
    input_schema={"type": "object"},
    # Tool outputs are untrusted sources explicitly
    output_schema={
        "type": "object",
        "properties": {
            "result": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.READ,
)

CALCULATOR_TOOL_SPEC = NodeSpec(
    # 3.1: safe arithmetic (agentos/engine/flows/calculator.py). No side effect; the output is UNTRUSTED like every
    # tool output (the expression may come from untrusted text) and keeps the input's confidentiality.
    type="calculator",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={
        "type": "object",
        "properties": {"expression": {"type": "string", "maxLength": 2000}},
        "required": ["expression"],
    },
    output_schema={"type": "object", "properties": {"result": {"type": "number"}}},
    side_effect=SideEffectClass.NONE,
)

# Built-in tools an agent can be given (bare names). Other node types are flow steps, not agent tools.
AGENT_TOOL_TYPES = ("calculator", "fetch_url", "send_email", "send_slack")

FETCH_URL_TOOL_SPEC = NodeSpec(
    type="fetch_url",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    },
    input_schema={
        "type": "object",
        "properties": {"url": {"type": "string"}},
    },
    # HTTP outputs are untrusted sources
    output_schema={
        "type": "object",
        "properties": {"content": {"type": "string"}},
    },
    side_effect=SideEffectClass.READ,
)

SEND_EMAIL_SINK_SPEC = NodeSpec(
    type="send_email",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    },
    input_schema={
        "type": "object",
        "properties": {
            "to": {"type": "string"},
            "subject": {"type": "string"},
            "body": {"type": "string"},
        },
        "required": ["to", "body"],
    },
    output_schema={
        "type": "object",
        "properties": {
            "status": {"type": "string"},
            "idempotency_key": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.EXTERNAL_SEND,
    idempotent=True,
    sink_rules={
        "to": SinkArgumentRule(
            required_integrity="trusted",
            allowlist_name="email_recipients",
        ),
        "body": SinkArgumentRule(
            required_integrity="untrusted",
            condition="body_internal_recipients_only",
        ),
        # 5.7a F01: the subject is message content too (it was the one send_email argument without a rule, so
        # untrusted or secret text reached external recipients). Same rule as the body.
        "subject": SinkArgumentRule(
            required_integrity="untrusted",
            condition="body_internal_recipients_only",
            only_when_present=True,
        ),
    },
)

APPROVAL_NODE_SPEC = NodeSpec(
    type="approval",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "prompt": {"type": "string"},
            "timeout_seconds": {"type": "number"},
            # 6.1 Part B: two-person approval (distinct users, not the requester or the flow author)
            "required_approvers": {"type": "integer", "minimum": 1, "maximum": 5},
            "different_groups": {"type": "boolean"},
            "approves": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "sink_node": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["sink_node", "args"],
            },
        },
        "required": ["approves"],
    },
    input_schema={"type": "object"},
    output_schema={
        "type": "object",
        "properties": {
            "approved": {"type": "boolean"},
            "data": {"type": "object"},
            "to": {"type": "string"},
            "body": {"type": "string"},
            # 4.0: an approved send_email subject / send_slack text can be mapped on (the engine already outputs
            # every approved argument under its own name)
            "subject": {"type": "string"},
            "text": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

VALIDATOR_NODE_SPEC = NodeSpec(
    type="validator",
    # 2.5b hardening: the same constrained types and limits as quarantined extraction (agentos/engine/flows/extraction.py)
    config_schema=_VALIDATOR_CONFIG_SCHEMA,
    input_schema={"type": "object"},
    output_schema={
        "type": "object",
        "properties": {
            "data": {"type": "object"},
            "to": {"type": "string"},
            "result": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

QUARANTINED_EXTRACTION_SPEC = NodeSpec(
    # 2.5b: declassifies untrusted text into strictly constrained fields with one direct model call;
    # outputs only validated values, labelled trusted (agentos/engine/flows/extraction.py).
    type="quarantined_extraction",
    config_schema=_EXTRACTION_CONFIG_SCHEMA,
    # the untrusted text arrives on ONE edge-mapped argument (default "text"; `config.input` renames it)
    input_schema={"type": "object", "properties": {"text": {"type": "string"}}},
    output_schema={"type": "object"},
    side_effect=SideEffectClass.NONE,
)

LOOP_NODE_SPEC = NodeSpec(
    type="loop",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "max_iterations": {"type": "integer", "minimum": 1, "maximum": 100},
            "condition": {"type": "string"},
        },
        "required": ["max_iterations"],
    },
    input_schema={"type": "object"},
    output_schema={"type": "object"},
    side_effect=SideEffectClass.NONE,
)

# ---------------------------------------------------------------------------
# 2.3 node catalog
# ---------------------------------------------------------------------------

HTTP_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]

HTTP_REQUEST_SPEC = NodeSpec(
    type="http_request",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "method": {"type": "string", "enum": HTTP_METHODS, "default": "GET"},
            # Templates may use {{ nodes.<id>.<field> }}; the label is the join of referenced values.
            "url": {"type": "string"},
            "query": {"type": "object", "additionalProperties": {"type": "string"}},
            "body": {"type": "string"},
            # Header values are strings, or {"vault": "<secret name>"} credentials bound to a pinned URL.
            "headers": {
                "type": "object",
                "additionalProperties": {
                    "anyOf": [
                        {"type": "string"},
                        {"type": "object", "properties": {"vault": {"type": "string"}}, "required": ["vault"],
                         "additionalProperties": False},
                    ]
                },
            },
            "timeout_s": {"type": "number", "minimum": 0.1, "maximum": 30},
            "max_bytes": {"type": "integer", "minimum": 1, "maximum": 5_000_000},
            # 5.1 (D9): an OAuth connection's bearer token, injected at send time (pinned, admin-allowlisted host
            # only; never in run state, events or the model's context; dropped on a redirect to another host)
            "auth": {"type": "object", "additionalProperties": False, "required": ["connection"],
                     "properties": {"connection": {"type": "string", "pattern": "^conn_[a-f0-9]{16}$"}}},
        },
    },
    input_schema={
        "type": "object",
        "properties": {
            "url": {"type": "string"},
            "query": {"type": "object"},
            "body": {},
            "headers": {"type": "object"},
        },
    },
    output_schema={
        "type": "object",
        "properties": {
            "status": {"type": "integer"},
            "headers": {"type": "object"},
            "body": {"type": "string"},
            "final_url": {"type": "string"},
            "truncated": {"type": "boolean"},
        },
    },
    # Effective side effect depends on the method (see effective_side_effect); the static value is the
    # strongest non-destructive one so the builder shows it as a sink.
    side_effect=SideEffectClass.EXTERNAL_SEND,
    idempotent=False,
    timeout_seconds=60,
    sink_rules={
        "url": SinkArgumentRule(required_integrity="trusted", allowlist_name="http_allowlist"),
        "body": SinkArgumentRule(required_integrity="untrusted", condition="untrusted_only_to_allowlisted_hosts"),
        "query": SinkArgumentRule(required_integrity="untrusted", condition="untrusted_only_to_allowlisted_hosts"),
        "headers": SinkArgumentRule(required_integrity="untrusted", condition="untrusted_only_to_allowlisted_hosts"),
    },
)

CONDITION_NODE_SPEC = NodeSpec(
    type="condition",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {"expression": {"type": "string", "minLength": 1}},
        "required": ["expression"],
    },
    input_schema={"type": "object", "properties": {}},
    output_schema={
        "type": "object",
        "properties": {"branch": {"type": "string", "enum": ["true", "false"]}, "result": {"type": "boolean"}},
    },
    side_effect=SideEffectClass.NONE,
)

MERGE_NODE_SPEC = NodeSpec(
    type="merge",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {"mode": {"type": "string", "enum": ["all", "first"], "default": "all"}},
    },
    input_schema={"type": "object", "properties": {}},
    output_schema={"type": "object", "properties": {"inputs": {"type": "object"}, "first": {"type": "string"}}},
    side_effect=SideEffectClass.NONE,
)

WAIT_NODE_SPEC = NodeSpec(
    type="wait",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {"delay_seconds": {"type": "number", "minimum": 0}},
        "required": ["delay_seconds"],
    },
    input_schema={"type": "object", "properties": {}},
    output_schema={"type": "object", "properties": {"resumed_at": {"type": "number"}}},
    side_effect=SideEffectClass.NONE,
)

ERROR_HANDLER_NODE_SPEC = NodeSpec(
    type="error_handler",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={"type": "object", "properties": {}},
    output_schema={
        "type": "object",
        "properties": {
            "failed_node": {"type": "string"},
            "error_type": {"type": "string"},
            "message": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.NONE,
)

SUBFLOW_NODE_SPEC = NodeSpec(
    type="subflow",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "flow_id": {"type": "string", "minLength": 1},
            "version": {"type": "integer", "minimum": 1},
        },
        "required": ["flow_id", "version"],
    },
    input_schema={"type": "object", "properties": {}},
    output_schema={"type": "object", "properties": {"outputs": {"type": "object"}}},
    side_effect=SideEffectClass.NONE,
)

_HTTP_SIDE_EFFECTS = {
    "GET": SideEffectClass.READ,
    "HEAD": SideEffectClass.READ,
    "POST": SideEffectClass.EXTERNAL_SEND,
    "PUT": SideEffectClass.EXTERNAL_SEND,
    "PATCH": SideEffectClass.EXTERNAL_SEND,
    "DELETE": SideEffectClass.DESTRUCTIVE,
}


def effective_side_effect(node_type: str, config: dict[str, Any] | None = None) -> SideEffectClass:
    """Side-effect class of a configured node (http_request depends on its method)."""
    spec = BUILTIN_NODE_SPECS.get(node_type)
    if node_type == "http_request":
        method = str((config or {}).get("method") or "GET").upper()
        return _HTTP_SIDE_EFFECTS.get(method, SideEffectClass.EXTERNAL_SEND)
    return spec.side_effect if spec else SideEffectClass.NONE


def is_checked_sink(node_type: str, config: dict[str, Any] | None = None) -> bool:
    """Whether sink rules must be evaluated for this node (http_request always, even for GET)."""
    if node_type == "http_request":
        return True
    return effective_side_effect(node_type, config) in (
        SideEffectClass.EXTERNAL_SEND, SideEffectClass.DESTRUCTIVE, SideEffectClass.WRITE,
    )


# 3.3: Slack message through an admin-configured incoming-webhook channel (text always escaped, unfurling off).
SEND_SLACK_SINK_SPEC = NodeSpec(
    type="send_slack",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={
        "type": "object",
        "properties": {
            "channel": {"type": "string"},
            "text": {"type": "string", "maxLength": 3000},
        },
        "required": ["channel", "text"],
    },
    output_schema={
        "type": "object",
        "properties": {"status": {"type": "string"}, "idempotency_key": {"type": "string"}},
    },
    side_effect=SideEffectClass.EXTERNAL_SEND,
    idempotent=True,
    recipient_arg="channel",
    sink_rules={
        "channel": SinkArgumentRule(required_integrity="trusted", condition="slack_channel_configured"),
        "text": SinkArgumentRule(required_integrity="untrusted", condition="text_internal_channel_only"),
    },
)

# 5.1 (D8): GitHub issue (or a comment when issue_number is set) through the admin's OAuth connection for that repo.
# EXTERNAL_SEND: the approval rules of external sinks apply; the repository must be trusted AND allowlisted.
GITHUB_ISSUE_SINK_SPEC = NodeSpec(
    type="github_issue",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={
        "type": "object",
        "properties": {
            "repo": {"type": "string", "description": "owner/repo on the admin allowlist"},
            "title": {"type": "string", "maxLength": 256},
            "body": {"type": "string", "maxLength": 60000},
            "issue_number": {"type": "integer", "minimum": 1},
        },
        "required": ["repo", "body"],
    },
    output_schema={
        "type": "object",
        "properties": {"status": {"type": "string"}, "number": {"type": "integer"}, "idempotency_key": {"type": "string"}},
    },
    side_effect=SideEffectClass.EXTERNAL_SEND,
    idempotent=True,
    recipient_arg="repo",
    sink_rules={
        "repo": SinkArgumentRule(required_integrity="trusted", condition="github_repo_allowlisted"),
        "title": SinkArgumentRule(required_integrity="untrusted", condition="text_internal_repo_only"),
        "body": SinkArgumentRule(required_integrity="untrusted", condition="text_internal_repo_only"),
    },
)

# 3.5: sandbox code tools (agentos/security/sandbox; design docs/evidence/3.5.md). Side effect NONE: they reach no network
# and no host file (only the run's sandbox workspace), so the code MAY be untrusted (LLM-written); every output is
# UNTRUSTED with the confidentiality of everything that went in. Fail closed when no sandbox backend is available.
_FILES_ARG = {"type": "object", "additionalProperties": {"type": "string"},
              "description": "optional {relative path: text} written into the run's sandbox workspace first"}
PYTHON_EXEC_TOOL_SPEC = NodeSpec(
    type="python_exec",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={"type": "object", "properties": {"code": {"type": "string", "maxLength": 200_000},
                                                   "files": _FILES_ARG}, "required": ["code"]},
    output_schema={"type": "object", "properties": {"exit_code": {"type": "integer"}, "stdout": {"type": "string"},
                                                    "stderr": {"type": "string"}, "files_out": {"type": "object"},
                                                    "limit_hit": {"type": "string"}}},
    side_effect=SideEffectClass.NONE,
)
SHELL_EXEC_TOOL_SPEC = NodeSpec(
    type="shell_exec",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={"type": "object", "properties": {"command": {"type": "string", "maxLength": 100_000},
                                                   "files": _FILES_ARG}, "required": ["command"]},
    output_schema=PYTHON_EXEC_TOOL_SPEC.output_schema,
    side_effect=SideEffectClass.NONE,
)
FILE_READ_TOOL_SPEC = NodeSpec(
    type="file_read",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={"type": "object", "properties": {"path": {"type": "string", "maxLength": 255}}, "required": ["path"]},
    output_schema={"type": "object", "properties": {"content": {"type": "string"}}},
    side_effect=SideEffectClass.NONE,
)
FILE_WRITE_TOOL_SPEC = NodeSpec(
    type="file_write",
    config_schema={"type": "object", "additionalProperties": False, "properties": {}},
    input_schema={"type": "object", "properties": {"path": {"type": "string", "maxLength": 255},
                                                   "content": {"type": "string"}}, "required": ["path", "content"]},
    output_schema={"type": "object", "properties": {"path": {"type": "string"}, "bytes": {"type": "integer"}}},
    side_effect=SideEffectClass.NONE,
)
SANDBOX_TOOL_TYPES = ("python_exec", "shell_exec", "file_read", "file_write")
AGENT_TOOL_TYPES = AGENT_TOOL_TYPES + SANDBOX_TOOL_TYPES

# 4.5: knowledge base search (agentos/integrations/knowledge; design docs/evidence/4.5.md D8). A flow step AND an agent tool.
# Every result is UNTRUSTED with the knowledge base's confidentiality, whoever uploaded the document; the flow must be
# on the KB's allowlist (checked at publish and at run time).
KNOWLEDGE_SEARCH_SPEC = NodeSpec(
    type="knowledge_search",
    config_schema={
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "kb": {"type": "string", "minLength": 1, "maxLength": 64},
            "top_k": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
            # optional fixed query (used when no `query` argument is mapped)
            "query": {"type": "string", "maxLength": 2000},
        },
        "required": ["kb"],
    },
    input_schema={
        "type": "object",
        "properties": {
            "query": {"type": "string", "maxLength": 2000},
            "kb": {"type": "string"},
            "top_k": {"type": "integer", "minimum": 1, "maximum": 20},
        },
    },
    output_schema={
        "type": "object",
        "properties": {
            "results": {"type": "array", "items": {"type": "object", "properties": {
                "text": {"type": "string"}, "doc": {"type": "string"}, "page": {"type": ["integer", "null"]},
                "score": {"type": "number"}}}},
            "mode_used": {"type": "string"},
        },
    },
    side_effect=SideEffectClass.READ,
)
AGENT_TOOL_TYPES = AGENT_TOOL_TYPES + ("knowledge_search",)

BUILTIN_NODE_SPECS: dict[str, NodeSpec] = {
    "knowledge_search": KNOWLEDGE_SEARCH_SPEC,
    "python_exec": PYTHON_EXEC_TOOL_SPEC,
    "shell_exec": SHELL_EXEC_TOOL_SPEC,
    "file_read": FILE_READ_TOOL_SPEC,
    "file_write": FILE_WRITE_TOOL_SPEC,
    "webhook_trigger": WEBHOOK_TRIGGER_SPEC,
    "manual_trigger": MANUAL_TRIGGER_SPEC,
    "inbox_trigger": INBOX_TRIGGER_SPEC,
    "llm": LLM_NODE_SPEC,
    "agent": AGENT_NODE_SPEC,
    "tool": TOOL_NODE_SPEC,
    "fetch_url": FETCH_URL_TOOL_SPEC,
    "calculator": CALCULATOR_TOOL_SPEC,
    "send_email": SEND_EMAIL_SINK_SPEC,
    "send_slack": SEND_SLACK_SINK_SPEC,
    "github_issue": GITHUB_ISSUE_SINK_SPEC,
    "approval": APPROVAL_NODE_SPEC,
    "validator": VALIDATOR_NODE_SPEC,
    "quarantined_extraction": QUARANTINED_EXTRACTION_SPEC,
    "loop": LOOP_NODE_SPEC,
    "http_request": HTTP_REQUEST_SPEC,
    "condition": CONDITION_NODE_SPEC,
    "merge": MERGE_NODE_SPEC,
    "wait": WAIT_NODE_SPEC,
    "error_handler": ERROR_HANDLER_NODE_SPEC,
    "subflow": SUBFLOW_NODE_SPEC,
}

# ------------------------------------------------------------------------------------------------ 6.2 redaction

_PII_TYPE_NAMES = ["email", "phone", "card", "iban", "aadhaar", "pan", "gstin", "ssn", "passport", "ip", "dob",
                   "address", "name"]  # = agentos.security.pii.detectors.PII_TYPES (checked by a test)
_REDACT_MODES = ["mask", "hash", "tokenize"]
REDACT_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "types": {"type": "array", "items": {"type": "string", "enum": _PII_TYPE_NAMES + ["*"]}, "maxItems": 20},
        "mode": {"type": "string", "enum": _REDACT_MODES},
        "modes": {"type": "object", "additionalProperties": {"type": "string", "enum": _REDACT_MODES},
                  "propertyNames": {"enum": _PII_TYPE_NAMES}},
    },
}

REDACT_NODE_SPEC = NodeSpec(
    # 6.2 (D7): a declassification node for PII only. Outputs mirror the inputs with the chosen PII types masked,
    # hashed or tokenized; confidentiality drops only for those types, integrity is unchanged (agentos/security/pii/redact.py)
    type="redact",
    config_schema=REDACT_CONFIG_SCHEMA,
    input_schema={"type": "object"},
    output_schema={"type": "object"},
    side_effect=SideEffectClass.NONE,
)
BUILTIN_NODE_SPECS["redact"] = REDACT_NODE_SPEC

# 6.2: every sink may redact the data reaching it automatically (``config.auto_redact``, same schema)
for _spec in BUILTIN_NODE_SPECS.values():
    if _spec.side_effect in (SideEffectClass.EXTERNAL_SEND, SideEffectClass.WRITE, SideEffectClass.DESTRUCTIVE):
        if _spec.config_schema:
            _spec.config_schema.setdefault("properties", {}).setdefault("auto_redact", REDACT_CONFIG_SCHEMA)
