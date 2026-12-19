"""Record what made a tool result incomplete, so it is reported instead of read as "nothing found".

A tool call can come back looking complete when it is not: the Wazuh Indexer answers HTTP 200
with some shards failed or the search timed out, the Manager API answers HTTP 200 with
``failed_items``, and composite tools (risk assessment, reports, compliance) catch a failed
sub-query and carry on. Without a record of it, a failed vulnerability query reads as "no
vulnerabilities" and a lower risk score.

``begin()`` opens a record for one tool call; the API layer and the composite tools call
``record()`` at the point a part of the data is missing; the server appends ``notice()`` to the
result. The record lives in a ContextVar, so concurrent tool calls never see each other's
entries, and tasks started with asyncio.gather inside a call share the call's record. Outside a
tool call (startup probes, health checks) ``record()`` does nothing.
"""

from contextvars import ContextVar, Token
from typing import Dict, List, Optional

# Bounds the notice: a fleet-wide failure would otherwise list every agent
MAX_ISSUES = 20
MAX_REASON_CHARS = 300

_issues: ContextVar[Optional[List[Dict[str, str]]]] = ContextVar("result_completeness_issues", default=None)


def begin() -> Token:
    """Start an empty record for the current tool call. Pass the token to end()."""
    return _issues.set([])


def end(token: Token) -> None:
    """Close the record opened by begin()."""
    _issues.reset(token)


def record(source: str, reason: str) -> None:
    """Note that part of the current result is missing or partial.

    source names the part (e.g. "risk_assessment.vulnerabilities" or "Indexer wazuh-alerts-*");
    reason says what went wrong. Repeats of the same entry are kept once.
    """
    issues = _issues.get()
    if issues is None:
        return
    reason = " ".join(str(reason).split())
    if len(reason) > MAX_REASON_CHARS:
        reason = reason[: MAX_REASON_CHARS - 3] + "..."
    entry = {"source": str(source), "reason": reason}
    if entry in issues:
        return
    if len(issues) >= MAX_ISSUES:
        if issues[-1].get("source") != "...":
            issues.append({"source": "...", "reason": "further issues were not listed"})
        return
    issues.append(entry)


def issues() -> List[Dict[str, str]]:
    """Copy of the issues recorded for the current tool call."""
    return list(_issues.get() or [])


def notice(truncated_chars: Optional[int] = None) -> str:
    """The text appended to a tool result, or "" when the result is complete.

    truncated_chars is the size cap when the response itself was cut to fit it.
    """
    lines = [f"- {i['source']}: {i['reason']}" for i in issues()]
    if truncated_chars:
        lines.append(
            f"- response: cut at {truncated_chars:,} characters; the data above is incomplete. "
            "Narrow the query (smaller limit, shorter time range, compact=true) for the rest."
        )
    if not lines:
        return ""
    return (
        "\n\n[Result completeness: PARTIAL]\n"
        "Parts of this result are missing or partial. Treat what is missing as unknown, "
        "not as zero, clean or compliant:\n" + "\n".join(lines)
    )
