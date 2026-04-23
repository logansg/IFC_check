from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class TraceNode:
    kind: str
    message: str
    line: int | None = None
    parents: tuple["TraceNode", ...] = ()
    ref: str | None = None


@dataclass(frozen=True)
class AbstractValue:
    label: str
    trace: TraceNode


@dataclass(frozen=True)
class Violation:
    kind: str
    file: str
    line: int
    actual_label: str
    required_label: str
    message: str
    trace: TraceNode


@dataclass
class Frame:
    env: dict[str, AbstractValue] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)


@dataclass
class BlockOutcome:
    frame: Frame | None
    returns: list[AbstractValue] = field(default_factory=list)


@dataclass(frozen=True)
class ControlContext:
    label: str
    trace: TraceNode | None = None


@dataclass(frozen=True)
class FunctionSummary:
    return_value: AbstractValue
    violations: tuple[Violation, ...]


def format_trace_path(trace: TraceNode) -> str:
    path: list[str] = []
    seen: set[int] = set()

    def visit(node: TraceNode) -> None:
        node_id = id(node)
        if node_id in seen:
            return
        seen.add(node_id)
        if node.parents:
            visit(node.parents[0])
        piece = node.message if node.line is None else f"{node.message} on line {node.line}"
        if not path or path[-1] != piece:
            path.append(piece)

    visit(trace)
    return " -> ".join(path)


def substitute_trace(trace: TraceNode, mapping: dict[str, TraceNode]) -> TraceNode:
    memo: dict[int, TraceNode] = {}

    def clone(node: TraceNode) -> TraceNode:
        node_id = id(node)
        if node_id in memo:
            return memo[node_id]
        if node.kind == "param" and node.ref in mapping:
            memo[node_id] = mapping[node.ref]
            return memo[node_id]
        cloned = TraceNode(
            kind=node.kind,
            message=node.message,
            line=node.line,
            parents=tuple(clone(parent) for parent in node.parents),
            ref=node.ref,
        )
        memo[node_id] = cloned
        return cloned

    return clone(trace)
