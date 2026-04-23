from __future__ import annotations

import ast
import io
import json
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ifc_checker.analyzer import AnalysisError, Analyzer, analyze_source
from ifc_checker.cli import main
from ifc_checker.model import format_trace_path
from ifc_checker.policy import LatticePolicy, PolicyError


VALID_POLICY = {
    "labels": ["Public", "Internal", "Secret"],
    "bottom": "Public",
    "top": "Secret",
    "order": [["Public", "Internal"], ["Internal", "Secret"]],
    "declassify_rules": [{"reason": "password_check", "from_at_most": "Secret", "to": "Public"}],
}


def policy() -> LatticePolicy:
    return LatticePolicy.from_data(VALID_POLICY)


class PolicyTests(unittest.TestCase):
    def test_valid_total_order(self) -> None:
        built = policy()
        self.assertTrue(built.can_flow_to("Public", "Secret"))
        self.assertEqual(built.join("Internal", "Secret"), "Secret")

    def test_valid_diamond_lattice(self) -> None:
        built = LatticePolicy.from_data(
            {
                "labels": ["Low", "A", "B", "High"],
                "bottom": "Low",
                "top": "High",
                "order": [["Low", "A"], ["Low", "B"], ["A", "High"], ["B", "High"]],
            }
        )
        self.assertEqual(built.join("A", "B"), "High")

    def test_invalid_missing_unique_join(self) -> None:
        with self.assertRaises(PolicyError):
            LatticePolicy.from_data(
                {
                    "labels": ["Low", "A", "B", "X", "Y", "Top"],
                    "bottom": "Low",
                    "top": "Top",
                    "order": [
                        ["Low", "A"],
                        ["Low", "B"],
                        ["A", "X"],
                        ["A", "Y"],
                        ["B", "X"],
                        ["B", "Y"],
                        ["X", "Top"],
                        ["Y", "Top"],
                    ],
                }
            )

    def test_unknown_label_in_declassify_rule(self) -> None:
        with self.assertRaises(PolicyError):
            LatticePolicy.from_data(
                {
                    "labels": ["Public", "Secret"],
                    "bottom": "Public",
                    "top": "Secret",
                    "order": [["Public", "Secret"]],
                    "declassify_rules": [{"reason": "test", "from_at_most": "Missing", "to": "Public"}],
                }
            )


class AnalysisTests(unittest.TestCase):
    def analyze(self, source: str):
        return analyze_source(textwrap.dedent(source), "<test>", policy())

    def test_explicit_assignment_violation(self) -> None:
        violations = self.analyze(
            """
            secret = source("Secret", name="password")
            low: "Public" = secret
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["assignment"])
        self.assertIn("password", format_trace_path(violations[0].trace))

    def test_explicit_sink_violation(self) -> None:
        violations = self.analyze(
            """
            secret = source("Secret", name="password")
            sink(secret, to="Public", name="stdout")
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["sink"])

    def test_implicit_flow_violation(self) -> None:
        violations = self.analyze(
            """
            flag = source("Secret", name="flag")
            low: "Public" = 0
            if flag:
                low = 1
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["assignment"])
        self.assertEqual(violations[0].trace.message, "assign low")
        self.assertEqual(violations[0].trace.parents[0].message, "branch")

    def test_loop_implicit_flow_violation(self) -> None:
        violations = self.analyze(
            """
            flag = source("Secret", name="flag")
            low: "Public" = 0
            while flag:
                low = 1
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["assignment"])

    def test_allowed_declassification(self) -> None:
        violations = self.analyze(
            """
            password = source("Secret", name="password")
            result = declassify(password, to="Public", reason="password_check")
            sink(result, to="Public", name="stdout")
            """
        )
        self.assertEqual(violations, [])

    def test_unknown_declassify_reason(self) -> None:
        violations = self.analyze(
            """
            password = source("Secret", name="password")
            result = declassify(password, to="Public", reason="unknown")
            sink(result, to="Public", name="stdout")
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["declassify", "sink"])

    def test_wrong_declassify_target(self) -> None:
        violations = self.analyze(
            """
            password = source("Secret", name="password")
            result = declassify(password, to="Internal", reason="password_check")
            sink(result, to="Public", name="stdout")
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["declassify", "sink"])

    def test_value_above_allowed_declassification_level(self) -> None:
        constrained = LatticePolicy.from_data(
            {
                "labels": ["Public", "Internal", "Secret"],
                "bottom": "Public",
                "top": "Secret",
                "order": [["Public", "Internal"], ["Internal", "Secret"]],
                "declassify_rules": [{"reason": "internal_only", "from_at_most": "Internal", "to": "Public"}],
            }
        )
        violations = analyze_source(
            textwrap.dedent(
                """
                password = source("Secret", name="password")
                result = declassify(password, to="Public", reason="internal_only")
                sink(result, to="Public", name="stdout")
                """
            ),
            "<test>",
            constrained,
        )
        self.assertEqual([violation.kind for violation in violations], ["declassify", "sink"])

    def test_function_return_violation(self) -> None:
        violations = self.analyze(
            """
            def leak(value) -> "Public":
                return value

            password = source("Secret", name="password")
            leak(password)
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["return"])

    def test_sink_inside_callee_is_reported(self) -> None:
        violations = self.analyze(
            """
            def publish(value):
                sink(value, to="Public", name="stdout")

            password = source("Secret", name="password")
            publish(password)
            """
        )
        self.assertEqual([violation.kind for violation in violations], ["sink"])

    def test_repeated_calls_reuse_summary_cache(self) -> None:
        source = textwrap.dedent(
            """
            def publish(value):
                sink(value, to="Public", name="stdout")

            a = source("Secret", name="a")
            b = source("Secret", name="b")
            publish(a)
            publish(b)
            """
        )
        analyzer = Analyzer(policy(), ast.parse(source), "<test>")
        violations = analyzer.run()
        self.assertEqual(len(violations), 2)
        self.assertEqual(len(analyzer.function_cache), 1)

    def test_recursion_is_rejected(self) -> None:
        with self.assertRaises(AnalysisError):
            self.analyze(
                """
                def loop(value):
                    return loop(value)

                loop(source("Secret"))
                """
            )

    def test_unsupported_syntax_reports_line(self) -> None:
        with self.assertRaises(AnalysisError) as caught:
            self.analyze(
                """
                values = [source("Secret") for _ in [1]]
                """
            )
        self.assertIn(":2:", str(caught.exception))


class CliTests(unittest.TestCase):
    def run_cli(self, policy_data: dict, program: str) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            policy_path = root / "policy.json"
            program_path = root / "program.py"
            policy_path.write_text(json.dumps(policy_data), encoding="utf-8")
            program_path.write_text(textwrap.dedent(program), encoding="utf-8")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(["check", str(policy_path), str(program_path)])
            return code, stdout.getvalue(), stderr.getvalue()

    def test_clean_program_exits_zero(self) -> None:
        code, stdout, stderr = self.run_cli(
            VALID_POLICY,
            """
            password = source("Secret", name="password")
            result = declassify(password, to="Public", reason="password_check")
            sink(result, to="Public", name="stdout")
            """,
        )
        self.assertEqual(code, 0)
        self.assertIn("No violations found.", stdout)
        self.assertEqual(stderr, "")

    def test_violating_program_exits_one(self) -> None:
        code, stdout, stderr = self.run_cli(
            VALID_POLICY,
            """
            password = source("Secret", name="password")
            sink(password, to="Public", name="stdout")
            """,
        )
        self.assertEqual(code, 1)
        self.assertIn("sink violation", stdout)
        self.assertEqual(stderr, "")

    def test_invalid_program_exits_two(self) -> None:
        code, stdout, stderr = self.run_cli(
            VALID_POLICY,
            """
            values = [source("Secret") for _ in [1]]
            """,
        )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("Analysis error", stderr)


if __name__ == "__main__":
    unittest.main()
