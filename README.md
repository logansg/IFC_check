# IFC Checker

A small policy-parameterized static information-flow checker for a restricted subset of Python.

The tool reads:
- a lattice policy in JSON
- a Python program using `source`, `sink`, and `declassify` markers

It reports:
- explicit-flow violations
- implicit-flow violations through control flow
- invalid declassification
- some same-file interprocedural flows through function calls

## Requirements

- Python 3.11+

## Repository Layout

- `ifc_checker/`: checker implementation
- `ifc_api.py`: marker functions used by analyzed programs
- `examples/`: sample policies and programs
- `tests/`: unit tests

## Run The Checker

From the repo root:

```bash
python3 -m ifc_checker check examples/policy.json examples/ok_program.py
```

Help:

```bash
python3 -m ifc_checker --help
python3 -m ifc_checker check --help
```

Exit codes:

- `0`: no violations
- `1`: violations found
- `2`: invalid policy or analysis error

## Example Files

- `examples/policy.json`: example lattice with `Public < Internal < Secret`
- `examples/ok_program.py`: allowed declassification example
- `examples/violating_program.py`: direct and implicit-flow violations
- `examples/function_program.py`: secret flow through a helper function
- `examples/paper_implicit_flow.py`: compact implicit-flow example for writeups

## Writing Programs

Analyzed programs should import from `ifc_api`:

```python
from ifc_api import source, sink, declassify
```

Common forms:

```python
secret = source("Secret", name="password")
sink(secret, to="Public", name="stdout")
public: "Public" = 0
result = declassify(secret, to="Public", reason="password_check")
```

These functions are analysis markers, not runtime APIs.

## Supported Subset

Supported statements:
- assignments
- annotated assignments
- expressions
- `if`
- `while`
- same-file `def`
- `return`
- `pass`

Supported expressions:
- names
- constants
- arithmetic / boolean / unary expressions
- comparisons
- calls
- tuples
- lists

Not supported:
- comprehensions
- classes
- exceptions
- async code
- decorators
- recursion
- arbitrary imports
- attribute or subscript mutation

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```
