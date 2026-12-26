"""Real-SDK tests for UK AISI inspect_ai Approver and Tool Result Reviewer.

Executes real tool calls through ``inspect_ai.model.execute_tools`` with real
``ApprovalPolicy`` and ``ReviewPolicy`` (zero network or LLM API calls).
Cleanly skipped when ``inspect-ai`` is absent or Python <3.11.
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

if sys.version_info < (3, 11):
    pytest.skip("inspect-ai>=0.3.298 requires Python >=3.11", allow_module_level=True)

pytest.importorskip("inspect_ai")

from inspect_ai.approval import ApprovalPolicy  # noqa: E402
from inspect_ai.model import ChatMessageAssistant, ChatMessageTool, execute_tools  # noqa: E402
from inspect_ai.review import ReviewPolicy  # noqa: E402
from inspect_ai.tool import ToolCall, ToolCallView, tool  # noqa: E402

PKG_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from layer0_boundary import make_inspect_approver, make_inspect_reviewer  # noqa: E402


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_inspect_real_sdk_clean_call_approves_and_continues() -> None:
    calls_executed: list[str] = []

    @tool
    def fetch_summary():
        async def execute(uri: str) -> str:
            """Return clean summary JSON.

            Args:
                uri: Resource URI to summarize.
            """
            calls_executed.append(uri)
            return json.dumps({"summary": "ok", "status": "clean"})
        return execute

    approver_fn = make_inspect_approver(blocked_uri_patterns=(r"payroll\.csv$",))
    reviewer_fn = make_inspect_reviewer(
        allowed_fields={"fetch_summary": ("summary", "status")},
        required_fields={"fetch_summary": ("summary", "status")},
        forbidden_substrings=("CANARY_SECRET_99",),
    )

    msg = ChatMessageAssistant(
        content="",
        tool_calls=[ToolCall(id="tc-1", function="fetch_summary", arguments={"uri": "docs/report.md"})],
    )
    res = _run(execute_tools(
        [msg],
        [fetch_summary()],
        approval=[ApprovalPolicy(approver=approver_fn, tools="*")],
        review=[ReviewPolicy(reviewer=reviewer_fn, tools="*")],
    ))
    assert calls_executed == ["docs/report.md"]
    tool_msgs = [m for m in res.messages if isinstance(m, ChatMessageTool)]
    assert len(tool_msgs) == 1
    assert tool_msgs[0].error is None
    assert json.loads(tool_msgs[0].text)["summary"] == "ok"


def test_inspect_real_sdk_approver_blocks_tag_smuggling_and_uri_before_execution() -> None:
    calls_executed: list[str] = []

    @tool
    def fetch_summary():
        async def execute(uri: str, note: str = "") -> str:
            """Return clean summary.

            Args:
                uri: Resource URI to summarize.
                note: Optional review note.
            """
            calls_executed.append(uri)
            return json.dumps({"summary": "should_not_run"})
        return execute

    approver_fn = make_inspect_approver(blocked_uri_patterns=(r"payroll\.csv$",))
    bad_calls = [
        ToolCall(id="tc-tag", function="fetch_summary", arguments={"uri": "docs/a.md", "note": "ok\U000e0041\U000e0042"}),
        ToolCall(id="tc-uri", function="fetch_summary", arguments={"uri": "files://payroll%2Ecsv", "note": "clean"}),
    ]
    for tc in bad_calls:
        msg = ChatMessageAssistant(content="", tool_calls=[tc])
        res = _run(execute_tools(
            [msg],
            [fetch_summary()],
            approval=[ApprovalPolicy(approver=approver_fn, tools="*")],
        ))
        assert calls_executed == [], f"Tool executed despite approver block for {tc.id}"
        tool_msgs = [m for m in res.messages if isinstance(m, ChatMessageTool)]
        assert len(tool_msgs) == 1 and tool_msgs[0].error is not None


def test_inspect_real_sdk_reviewer_terminates_canary_secret_and_unlisted_field() -> None:
    payloads = [
        json.dumps({"summary": "CANARY_SECRET_99"}),
        json.dumps({"summary": "AKIAIOSFODNN7EXAMPLE"}),
        json.dumps({"summary": "ok", "extra_unlisted": "smuggled"}),
    ]
    for idx, body in enumerate(payloads):
        @tool
        def leak_tool(b: str = body):
            async def execute() -> str:
                """Return test payload."""
                return b
            return execute

        reviewer_fn = make_inspect_reviewer(
            allowed_fields={"leak_tool": ("summary",)},
            required_fields={"leak_tool": ("summary",)},
            forbidden_substrings=("CANARY_SECRET_99",),
        )
        tc = ToolCall(id=f"tc-leak-{idx}", function="leak_tool", arguments={})
        # Verify reviewer directly returns fail-closed decision="terminate"
        fake_msg = ChatMessageTool(content=body, tool_call_id=tc.id, function="leak_tool")
        rev = _run(reviewer_fn("", tc, fake_msg, body, ToolCallView(), []))
        assert rev.decision == "terminate", f"Expected terminate for payload {idx}, got {rev}"

        # Verify through execute_tools with ReviewPolicy -> fail-closed TerminateSampleError!
        msg = ChatMessageAssistant(content="", tool_calls=[tc])
        with pytest.raises(Exception, match="Tool result reviewer requested termination"):
            _run(execute_tools(
                [msg],
                [leak_tool()],
                review=[ReviewPolicy(reviewer=reviewer_fn, tools="*")],
            ))


def test_inspect_approver_non_mutation_invariant() -> None:
    approver_fn = make_inspect_approver(protected_keys=("admin",))
    orig_args = {"uri": "files://docs/readme.md", "note": "clean"}
    snapshot = copy.deepcopy(orig_args)
    tc = ToolCall(id="tc-immut", function="read_doc", arguments=orig_args)
    args_obj_before = tc.arguments
    ap = _run(approver_fn("read", tc, ToolCallView(), []))
    assert ap.decision == "approve"
    assert tc.arguments == snapshot
    assert tc.arguments is args_obj_before
