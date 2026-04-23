from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path

from .model import (
    AbstractValue,
    BlockOutcome,
    ControlContext,
    Frame,
    FunctionSummary,
    TraceNode,
    Violation,
    format_trace_path,
    substitute_trace,
)
from .policy import LatticePolicy


class AnalysisError(Exception):
    pass


class UnsupportedSyntaxError(AnalysisError):
    pass


class Analyzer:
    def __init__(self, policy: LatticePolicy, tree: ast.Module, filename: str) -> None:
        self.policy = policy
        self.tree = tree
        self.filename = filename
        self.functions: dict[str, ast.FunctionDef] = {}
        self.module_statements: list[ast.stmt] = []
        self.function_cache: dict[tuple[str, tuple[str, ...]], FunctionSummary] = {}
        self.call_stack: list[str] = []

    def run(self) -> list[Violation]:
        self._collect_and_validate()
        frame = Frame()
        violations: list[Violation] = []
        self._analyze_block(self.module_statements, frame, self._root_pc(), violations, in_function=False)
        return self._dedupe_violations(violations)

    def _collect_and_validate(self) -> None:
        for stmt in self.tree.body:
            if isinstance(stmt, ast.FunctionDef):
                if stmt.decorator_list:
                    self._unsupported(stmt, "decorators are not supported")
                if stmt.name in self.functions:
                    self._unsupported(stmt, f"duplicate function definition for {stmt.name!r}")
                self.functions[stmt.name] = stmt
            else:
                self.module_statements.append(stmt)

        for stmt in self.tree.body:
            self._validate_stmt(stmt, in_function=False, allow_function_defs=True)

    def _validate_stmt(self, stmt: ast.stmt, *, in_function: bool, allow_function_defs: bool) -> None:
        if isinstance(stmt, ast.FunctionDef):
            if not allow_function_defs:
                self._unsupported(stmt, "nested function definitions are not supported")
            self._validate_function(stmt)
            return
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if not isinstance(target, ast.Name):
                    self._unsupported(target, "only simple name assignments are supported")
            self._validate_expr(stmt.value)
            return
        if isinstance(stmt, ast.AnnAssign):
            if not isinstance(stmt.target, ast.Name):
                self._unsupported(stmt.target, "only simple name annotations are supported")
            self._extract_annotation_label(stmt.annotation, stmt)
            if stmt.value is not None:
                self._validate_expr(stmt.value)
            return
        if isinstance(stmt, ast.Expr):
            self._validate_expr(stmt.value)
            return
        if isinstance(stmt, ast.If):
            self._validate_expr(stmt.test)
            for child in stmt.body:
                self._validate_stmt(child, in_function=in_function, allow_function_defs=False)
            for child in stmt.orelse:
                self._validate_stmt(child, in_function=in_function, allow_function_defs=False)
            return
        if isinstance(stmt, ast.While):
            self._validate_expr(stmt.test)
            for child in stmt.body:
                self._validate_stmt(child, in_function=in_function, allow_function_defs=False)
            for child in stmt.orelse:
                self._unsupported(child, "while-else is not supported")
            return
        if isinstance(stmt, ast.Return):
            if not in_function:
                self._unsupported(stmt, "return is only supported inside functions")
            if stmt.value is not None:
                self._validate_expr(stmt.value)
            return
        if isinstance(stmt, ast.Pass):
            return
        if isinstance(stmt, ast.ImportFrom):
            if stmt.module != "ifc_api" or stmt.level != 0:
                self._unsupported(stmt, "only 'from ifc_api import ...' is supported")
            return
        self._unsupported(stmt, f"{type(stmt).__name__} is not supported")

    def _validate_function(self, node: ast.FunctionDef) -> None:
        args = node.args
        if args.posonlyargs or args.kwonlyargs or args.defaults or args.kw_defaults or args.vararg or args.kwarg:
            self._unsupported(node, "only simple positional arguments without defaults are supported")
        for arg in args.args:
            if arg.annotation is not None:
                self._unsupported(arg, "parameter annotations are not supported")
        if node.returns is not None:
            self._extract_annotation_label(node.returns, node)
        for child in node.body:
            self._validate_stmt(child, in_function=True, allow_function_defs=False)

    def _validate_expr(self, expr: ast.AST) -> None:
        if isinstance(expr, (ast.Name, ast.Constant)):
            return
        if isinstance(expr, ast.BinOp):
            self._validate_expr(expr.left)
            self._validate_expr(expr.right)
            return
        if isinstance(expr, ast.BoolOp):
            for value in expr.values:
                self._validate_expr(value)
            return
        if isinstance(expr, ast.UnaryOp):
            self._validate_expr(expr.operand)
            return
        if isinstance(expr, ast.Compare):
            self._validate_expr(expr.left)
            for comparator in expr.comparators:
                self._validate_expr(comparator)
            return
        if isinstance(expr, ast.Tuple):
            for elt in expr.elts:
                self._validate_expr(elt)
            return
        if isinstance(expr, ast.List):
            for elt in expr.elts:
                self._validate_expr(elt)
            return
        if isinstance(expr, ast.Call):
            self._validate_call(expr)
            return
        self._unsupported(expr, f"{type(expr).__name__} is not supported in expressions")

    def _validate_call(self, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Name):
            self._unsupported(call, "only direct function calls are supported")
        if any(isinstance(arg, ast.Starred) for arg in call.args):
            self._unsupported(call, "starred call arguments are not supported")
        func_name = call.func.id
        for arg in call.args:
            self._validate_expr(arg)
        for keyword in call.keywords:
            if keyword.arg is None:
                self._unsupported(call, "dictionary expansion in calls is not supported")
            self._validate_expr(keyword.value)
        if func_name in {"source", "sink", "declassify"}:
            return
        if func_name in self.functions:
            if call.keywords:
                self._unsupported(call, "keyword arguments are not supported for user-defined functions")
            return
        self._unsupported(call, f"unknown function {func_name!r}")

    def _analyze_block(
        self,
        statements: list[ast.stmt],
        frame: Frame,
        pc: ControlContext,
        violations: list[Violation],
        *,
        in_function: bool,
    ) -> BlockOutcome:
        current = self._clone_frame(frame)
        returns: list[AbstractValue] = []

        for stmt in statements:
            if current is None:
                break
            outcome = self._analyze_stmt(stmt, current, pc, violations, in_function=in_function)
            returns.extend(outcome.returns)
            current = outcome.frame

        return BlockOutcome(current, returns)

    def _analyze_stmt(
        self,
        stmt: ast.stmt,
        frame: Frame,
        pc: ControlContext,
        violations: list[Violation],
        *,
        in_function: bool,
    ) -> BlockOutcome:
        if isinstance(stmt, ast.Assign):
            value = self._eval_expr(stmt.value, frame, pc, violations)
            for target in stmt.targets:
                self._assign_name(target.id, value, stmt, frame, pc, violations)
            return BlockOutcome(frame, [])

        if isinstance(stmt, ast.AnnAssign):
            label = self._extract_annotation_label(stmt.annotation, stmt)
            self.policy.validate_label(label)
            frame.annotations[stmt.target.id] = label
            if stmt.value is not None:
                value = self._eval_expr(stmt.value, frame, pc, violations)
                self._assign_name(stmt.target.id, value, stmt, frame, pc, violations)
            return BlockOutcome(frame, [])

        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, frame, pc, violations)
            return BlockOutcome(frame, [])

        if isinstance(stmt, ast.Pass):
            return BlockOutcome(frame, [])

        if isinstance(stmt, ast.ImportFrom):
            return BlockOutcome(frame, [])

        if isinstance(stmt, ast.If):
            condition = self._eval_expr(stmt.test, frame, pc, violations)
            branch_pc = self._extend_pc(pc, condition, stmt.lineno, "branch")
            then_outcome = self._analyze_block(
                stmt.body,
                self._clone_frame(frame),
                branch_pc,
                violations,
                in_function=in_function,
            )
            else_outcome = self._analyze_block(
                stmt.orelse,
                self._clone_frame(frame),
                branch_pc,
                violations,
                in_function=in_function,
            )
            merged_frame = self._merge_optional_frames(then_outcome.frame, else_outcome.frame, stmt.lineno, "merge branch state")
            return BlockOutcome(merged_frame, then_outcome.returns + else_outcome.returns)

        if isinstance(stmt, ast.While):
            base_frame = self._clone_frame(frame)
            current = self._clone_frame(frame)
            loop_returns: list[AbstractValue] = []
            max_iterations = max(4, len(self.policy.labels) * (len(frame.env) + 1) + 2)
            for _ in range(max_iterations):
                condition = self._eval_expr(stmt.test, current, pc, violations)
                loop_pc = self._extend_pc(pc, condition, stmt.lineno, "loop condition")
                body_outcome = self._analyze_block(
                    stmt.body,
                    self._clone_frame(current),
                    loop_pc,
                    violations,
                    in_function=in_function,
                )
                loop_returns.extend(body_outcome.returns)
                if body_outcome.frame is None:
                    candidate = self._clone_frame(base_frame)
                else:
                    candidate = self._merge_frames(base_frame, body_outcome.frame, stmt.lineno, "merge loop state")
                if self._frame_label_signature(candidate) == self._frame_label_signature(current):
                    return BlockOutcome(candidate, loop_returns)
                current = candidate
            raise AnalysisError(
                f"{self.filename}:{stmt.lineno}: loop analysis did not converge; this subset only supports monotone label updates"
            )

        if isinstance(stmt, ast.Return):
            value = self._literal_value(None, stmt.lineno)
            if stmt.value is not None:
                value = self._eval_expr(stmt.value, frame, pc, violations)
            actual_label = self.policy.join(value.label, pc.label)
            returned = AbstractValue(
                actual_label,
                TraceNode(
                    kind="return",
                    message="return",
                    line=stmt.lineno,
                    parents=self._parents_for_effect(value.trace, pc.trace),
                ),
            )
            return BlockOutcome(None, [returned])

        raise AssertionError(f"unexpected statement {stmt!r}")

    def _eval_expr(
        self,
        expr: ast.AST,
        frame: Frame,
        pc: ControlContext,
        violations: list[Violation],
    ) -> AbstractValue:
        if isinstance(expr, ast.Name):
            if expr.id not in frame.env:
                raise AnalysisError(f"{self.filename}:{expr.lineno}: use of undefined variable {expr.id!r}")
            return frame.env[expr.id]

        if isinstance(expr, ast.Constant):
            return self._literal_value(expr.value, getattr(expr, "lineno", None))

        if isinstance(expr, ast.BinOp):
            left = self._eval_expr(expr.left, frame, pc, violations)
            right = self._eval_expr(expr.right, frame, pc, violations)
            return self._join_values(left, right, expr.lineno, "compute expression")

        if isinstance(expr, ast.BoolOp):
            values = [self._eval_expr(value, frame, pc, violations) for value in expr.values]
            return self._join_many(values, expr.lineno, "evaluate boolean expression")

        if isinstance(expr, ast.UnaryOp):
            operand = self._eval_expr(expr.operand, frame, pc, violations)
            return AbstractValue(
                operand.label,
                TraceNode(kind="expr", message="evaluate unary expression", line=expr.lineno, parents=(operand.trace,)),
            )

        if isinstance(expr, ast.Compare):
            parts = [self._eval_expr(expr.left, frame, pc, violations)] + [
                self._eval_expr(comparator, frame, pc, violations) for comparator in expr.comparators
            ]
            return self._join_many(parts, expr.lineno, "evaluate comparison")

        if isinstance(expr, ast.Tuple):
            values = [self._eval_expr(elt, frame, pc, violations) for elt in expr.elts]
            return self._join_many(values, expr.lineno, "build tuple")

        if isinstance(expr, ast.List):
            values = [self._eval_expr(elt, frame, pc, violations) for elt in expr.elts]
            return self._join_many(values, expr.lineno, "build list")

        if isinstance(expr, ast.Call):
            return self._eval_call(expr, frame, pc, violations)

        raise AssertionError(f"unexpected expression {expr!r}")

    def _eval_call(
        self,
        call: ast.Call,
        frame: Frame,
        pc: ControlContext,
        violations: list[Violation],
    ) -> AbstractValue:
        func_name = call.func.id

        if func_name == "source":
            label = self._string_call_arg(call, 0, "label")
            self.policy.validate_label(label)
            name = self._optional_string_call_arg(call, 1, "name")
            message = f"source {name} ({label})" if name else f"source ({label})"
            return AbstractValue(label, TraceNode(kind="source", message=message, line=call.lineno))

        if func_name == "sink":
            value_expr = self._call_arg(call, 0, "value")
            value = self._eval_expr(value_expr, frame, pc, violations)
            target = self._string_call_arg(call, 1, "to")
            self.policy.validate_label(target)
            name = self._optional_string_call_arg(call, 2, "name")
            actual_label = self.policy.join(value.label, pc.label)
            sink_name = name or target
            trace = TraceNode(
                kind="sink",
                message=f"sink {sink_name}",
                line=call.lineno,
                parents=self._parents_for_effect(value.trace, pc.trace),
            )
            if not self.policy.can_flow_to(actual_label, target):
                violations.append(
                    Violation(
                        kind="sink",
                        file=self.filename,
                        line=call.lineno,
                        actual_label=actual_label,
                        required_label=target,
                        message=f"value reaching sink {sink_name!r} cannot flow to {target}",
                        trace=trace,
                    )
                )
            return AbstractValue(actual_label, trace)

        if func_name == "declassify":
            value_expr = self._call_arg(call, 0, "value")
            value = self._eval_expr(value_expr, frame, pc, violations)
            target = self._string_call_arg(call, 1, "to")
            reason = self._string_call_arg(call, 2, "reason")
            self.policy.validate_label(target)
            trace = TraceNode(
                kind="declassify",
                message=f"declassify {reason} to {target}",
                line=call.lineno,
                parents=(value.trace,),
            )
            if self.policy.allowed_declassification(value.label, target, reason):
                return AbstractValue(target, trace)
            violations.append(
                Violation(
                    kind="declassify",
                    file=self.filename,
                    line=call.lineno,
                    actual_label=value.label,
                    required_label=target,
                    message=f"declassification {reason!r} does not allow {value.label} to flow to {target}",
                    trace=trace,
                )
            )
            return AbstractValue(value.label, trace)

        if func_name in self.functions:
            if func_name in self.call_stack:
                raise AnalysisError(f"{self.filename}:{call.lineno}: unsupported recursion involving {func_name!r}")
            actuals = [self._eval_expr(arg, frame, pc, violations) for arg in call.args]
            parameters = self.functions[func_name].args.args
            if len(parameters) != len(actuals):
                raise AnalysisError(
                    f"{self.filename}:{call.lineno}: function {func_name!r} expects {len(parameters)} arguments but got {len(actuals)}"
                )
            summary = self._get_function_summary(func_name, actuals)
            mapping = {
                param.arg: actual.trace
                for param, actual in zip(parameters, actuals)
            }
            for violation in summary.violations:
                violations.append(replace(violation, trace=substitute_trace(violation.trace, mapping)))
            return replace(summary.return_value, trace=substitute_trace(summary.return_value.trace, mapping))

        raise AssertionError(f"unexpected function call {func_name!r}")

    def _get_function_summary(self, name: str, actuals: list[AbstractValue]) -> FunctionSummary:
        key = (name, tuple(value.label for value in actuals))
        cached = self.function_cache.get(key)
        if cached is not None:
            return cached

        function = self.functions[name]
        self.call_stack.append(name)
        local_violations: list[Violation] = []
        try:
            parameters = function.args.args
            if len(parameters) != len(actuals):
                raise AnalysisError(
                    f"{self.filename}:{function.lineno}: function {name!r} expects {len(parameters)} arguments but got {len(actuals)}"
                )
            frame = Frame(
                env={
                    parameter.arg: AbstractValue(
                        label=value.label,
                        trace=TraceNode(
                            kind="param",
                            message=f"parameter {parameter.arg}",
                            line=function.lineno,
                            ref=parameter.arg,
                        ),
                    )
                    for parameter, value in zip(parameters, actuals)
                }
            )
            outcome = self._analyze_block(function.body, frame, self._root_pc(), local_violations, in_function=True)
            return_values = list(outcome.returns)
            if outcome.frame is not None:
                return_values.append(self._literal_value(None, function.end_lineno or function.lineno))
            if not return_values:
                return_values.append(self._literal_value(None, function.end_lineno or function.lineno))
            summary_value = self._join_many(return_values, function.lineno, f"merge returns of {name}")

            if function.returns is not None:
                required = self._extract_annotation_label(function.returns, function)
                self.policy.validate_label(required)
                for returned in return_values:
                    if not self.policy.can_flow_to(returned.label, required):
                        local_violations.append(
                            Violation(
                                kind="return",
                                file=self.filename,
                                line=function.lineno,
                                actual_label=returned.label,
                                required_label=required,
                                message=f"function {name!r} may return {returned.label} where {required} is required",
                                trace=returned.trace,
                            )
                        )

            summary = FunctionSummary(
                return_value=summary_value,
                violations=tuple(self._dedupe_violations(local_violations)),
            )
            self.function_cache[key] = summary
            return summary
        finally:
            self.call_stack.pop()

    def _assign_name(
        self,
        name: str,
        value: AbstractValue,
        stmt: ast.Assign | ast.AnnAssign,
        frame: Frame,
        pc: ControlContext,
        violations: list[Violation],
    ) -> None:
        label = self.policy.join(value.label, pc.label)
        assigned = AbstractValue(
            label,
            TraceNode(
                kind="assign",
                message=f"assign {name}",
                line=stmt.lineno,
                parents=self._parents_for_effect(value.trace, pc.trace),
            ),
        )
        frame.env[name] = assigned
        required = frame.annotations.get(name)
        if required is not None and not self.policy.can_flow_to(assigned.label, required):
            violations.append(
                Violation(
                    kind="assignment",
                    file=self.filename,
                    line=stmt.lineno,
                    actual_label=assigned.label,
                    required_label=required,
                    message=f"value assigned to {name!r} cannot flow to {required}",
                    trace=assigned.trace,
                )
            )

    def _clone_frame(self, frame: Frame) -> Frame:
        return Frame(env=dict(frame.env), annotations=dict(frame.annotations))

    def _merge_optional_frames(
        self,
        left: Frame | None,
        right: Frame | None,
        line: int,
        reason: str,
    ) -> Frame | None:
        if left is None:
            return self._clone_frame(right) if right is not None else None
        if right is None:
            return self._clone_frame(left)
        return self._merge_frames(left, right, line, reason)

    def _merge_frames(self, left: Frame, right: Frame, line: int, reason: str) -> Frame:
        merged = Frame()
        for name in left.env.keys() & right.env.keys():
            merged.env[name] = self._join_values(left.env[name], right.env[name], line, f"{reason} for {name}")
        for name, label in left.annotations.items():
            if right.annotations.get(name) == label:
                merged.annotations[name] = label
        return merged

    def _join_values(self, left: AbstractValue, right: AbstractValue, line: int, reason: str) -> AbstractValue:
        label = self.policy.join(left.label, right.label)
        if left.trace == right.trace and left.label == right.label:
            return left
        return AbstractValue(
            label,
            TraceNode(kind="merge", message=reason, line=line, parents=(left.trace, right.trace)),
        )

    def _join_many(self, values: list[AbstractValue], line: int, reason: str) -> AbstractValue:
        if not values:
            return self._literal_value(None, line)
        result = values[0]
        for value in values[1:]:
            result = self._join_values(result, value, line, reason)
        return result

    def _root_pc(self) -> ControlContext:
        return ControlContext(label=self.policy.bottom, trace=None)

    def _extend_pc(self, pc: ControlContext, condition: AbstractValue, line: int, message: str) -> ControlContext:
        if condition.label == self.policy.bottom:
            return pc
        return ControlContext(
            label=self.policy.join(pc.label, condition.label),
            trace=TraceNode(
                kind="pc",
                message=message,
                line=line,
                parents=self._parents_for_effect(condition.trace, pc.trace),
            ),
        )

    def _parents_for_effect(self, value_trace: TraceNode, pc_trace: TraceNode | None) -> tuple[TraceNode, ...]:
        if pc_trace is None:
            return (value_trace,)
        return (pc_trace, value_trace)

    def _literal_value(self, value: object, line: int | None) -> AbstractValue:
        return AbstractValue(
            self.policy.bottom,
            TraceNode(kind="literal", message=f"literal {value!r}", line=line),
        )

    def _frame_label_signature(self, frame: Frame) -> tuple[tuple[str, str], ...]:
        return tuple(sorted((name, value.label) for name, value in frame.env.items()))

    def _call_arg(self, call: ast.Call, position: int, keyword: str) -> ast.AST:
        if position < len(call.args):
            return call.args[position]
        for item in call.keywords:
            if item.arg == keyword:
                return item.value
        raise AnalysisError(f"{self.filename}:{call.lineno}: missing required argument {keyword!r}")

    def _string_call_arg(self, call: ast.Call, position: int, keyword: str) -> str:
        value = self._call_arg(call, position, keyword)
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            raise AnalysisError(f"{self.filename}:{call.lineno}: argument {keyword!r} must be a string literal")
        return value.value

    def _optional_string_call_arg(self, call: ast.Call, position: int, keyword: str) -> str | None:
        has_positional = position < len(call.args)
        has_keyword = any(item.arg == keyword for item in call.keywords)
        if not has_positional and not has_keyword:
            return None
        return self._string_call_arg(call, position, keyword)

    def _extract_annotation_label(self, annotation: ast.AST, node: ast.AST) -> str:
        if not isinstance(annotation, ast.Constant) or not isinstance(annotation.value, str):
            self._unsupported(node, 'label annotations must be string literals such as "Public"')
        return annotation.value

    def _unsupported(self, node: ast.AST, message: str) -> None:
        line = getattr(node, "lineno", "?")
        raise UnsupportedSyntaxError(f"{self.filename}:{line}: {message}")

    def _dedupe_violations(self, violations: list[Violation]) -> list[Violation]:
        seen: set[tuple[str, str, int, str, str, str, str]] = set()
        deduped: list[Violation] = []
        for violation in violations:
            key = (
                violation.kind,
                violation.file,
                violation.line,
                violation.actual_label,
                violation.required_label,
                violation.message,
                format_trace_path(violation.trace),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(violation)
        return deduped


def analyze_source(source: str, filename: str, policy: LatticePolicy) -> list[Violation]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        line = exc.lineno or "?"
        raise AnalysisError(f"{filename}:{line}: syntax error: {exc.msg}") from exc
    analyzer = Analyzer(policy, tree, filename)
    return analyzer.run()


def analyze_file(policy: LatticePolicy, path: str | Path) -> list[Violation]:
    program_path = Path(path)
    try:
        source = program_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise AnalysisError(f"program file not found: {program_path}") from exc
    except OSError as exc:
        raise AnalysisError(f"could not read program file {program_path}: {exc}") from exc
    return analyze_source(source, str(program_path), policy)
