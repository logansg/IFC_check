from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class DeclassifyRule:
    reason: str
    from_at_most: str
    to: str


@dataclass(frozen=True)
class LatticePolicy:
    labels: tuple[str, ...]
    bottom: str
    top: str
    closure: dict[str, frozenset[str]]
    joins: dict[tuple[str, str], str]
    declassify_rules: tuple[DeclassifyRule, ...]

    @classmethod
    def from_data(cls, data: dict) -> "LatticePolicy":
        labels_raw = data.get("labels")
        if not isinstance(labels_raw, list) or not labels_raw:
            raise PolicyError("policy.labels must be a non-empty list")
        labels = tuple(labels_raw)
        if len(set(labels)) != len(labels):
            raise PolicyError("policy.labels must not contain duplicates")

        bottom = data.get("bottom")
        top = data.get("top")
        if bottom not in labels:
            raise PolicyError("policy.bottom must name a known label")
        if top not in labels:
            raise PolicyError("policy.top must name a known label")

        edges_raw = data.get("order")
        if not isinstance(edges_raw, list):
            raise PolicyError("policy.order must be a list of [low, high] pairs")

        closure: dict[str, set[str]] = {label: {label} for label in labels}
        for edge in edges_raw:
            if not isinstance(edge, list) or len(edge) != 2:
                raise PolicyError("each order edge must be a [low, high] pair")
            low, high = edge
            if low not in closure or high not in closure:
                raise PolicyError(f"unknown label in order edge {edge!r}")
            closure[low].add(high)

        changed = True
        while changed:
            changed = False
            for label in labels:
                expanded = set(closure[label])
                for reachable in list(closure[label]):
                    expanded |= closure[reachable]
                if expanded != closure[label]:
                    closure[label] = expanded
                    changed = True

        for left in labels:
            for right in labels:
                if left != right and right in closure[left] and left in closure[right]:
                    raise PolicyError(f"policy.order is not antisymmetric: {left!r} and {right!r} form a cycle")

        for label in labels:
            if label not in closure[bottom]:
                raise PolicyError(f"bottom label {bottom!r} must flow to every label, but not to {label!r}")
            if top not in closure[label]:
                raise PolicyError(f"top label {top!r} must be above every label, but {label!r} does not flow to it")

        joins: dict[tuple[str, str], str] = {}
        frozen_closure = {label: frozenset(reachable) for label, reachable in closure.items()}
        for left in labels:
            for right in labels:
                upper_bounds = [
                    candidate
                    for candidate in labels
                    if candidate in closure[left] and candidate in closure[right]
                ]
                minimal = [
                    candidate
                    for candidate in upper_bounds
                    if not any(
                        other != candidate
                        and candidate in closure[other]
                        and other in upper_bounds
                        for other in upper_bounds
                    )
                ]
                if len(minimal) != 1:
                    raise PolicyError(
                        f"labels {left!r} and {right!r} do not have a unique join; got {minimal!r}"
                    )
                joins[(left, right)] = minimal[0]

        rules_raw = data.get("declassify_rules", [])
        if not isinstance(rules_raw, list):
            raise PolicyError("policy.declassify_rules must be a list")

        rules: list[DeclassifyRule] = []
        for rule in rules_raw:
            if not isinstance(rule, dict):
                raise PolicyError("each declassify rule must be an object")
            reason = rule.get("reason")
            from_at_most = rule.get("from_at_most")
            to = rule.get("to")
            if not isinstance(reason, str) or not reason:
                raise PolicyError("declassify rule reason must be a non-empty string")
            if from_at_most not in labels:
                raise PolicyError(f"declassify rule {reason!r} references unknown label {from_at_most!r}")
            if to not in labels:
                raise PolicyError(f"declassify rule {reason!r} references unknown target label {to!r}")
            rules.append(DeclassifyRule(reason=reason, from_at_most=from_at_most, to=to))

        return cls(
            labels=labels,
            bottom=bottom,
            top=top,
            closure=frozen_closure,
            joins=joins,
            declassify_rules=tuple(rules),
        )

    def validate_label(self, label: str) -> None:
        if label not in self.closure:
            raise PolicyError(f"unknown label {label!r}")

    def can_flow_to(self, source: str, target: str) -> bool:
        self.validate_label(source)
        self.validate_label(target)
        return target in self.closure[source]

    def join(self, left: str, right: str) -> str:
        self.validate_label(left)
        self.validate_label(right)
        return self.joins[(left, right)]

    def allowed_declassification(self, from_label: str, to: str, reason: str) -> bool:
        self.validate_label(from_label)
        self.validate_label(to)
        for rule in self.declassify_rules:
            if rule.reason == reason and rule.to == to and self.can_flow_to(from_label, rule.from_at_most):
                return True
        return False


def load_policy(path: str | Path) -> LatticePolicy:
    policy_path = Path(path)
    try:
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {policy_path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"invalid JSON in policy file {policy_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("policy file must contain a JSON object")
    return LatticePolicy.from_data(raw)
