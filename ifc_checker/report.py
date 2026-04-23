from __future__ import annotations

from .model import Violation, format_trace_path


def format_violation(violation: Violation) -> str:
    lines = [
        f"{violation.file}:{violation.line}: {violation.kind} violation",
        f"  actual label: {violation.actual_label}",
        f"  required label: {violation.required_label}",
        f"  detail: {violation.message}",
        f"  path: {format_trace_path(violation.trace)}",
    ]
    return "\n".join(lines)
