"""Detección como código para OT: reglas en JSON, probadas contra capturas."""
from .rules import RuleError, load_rules, load_rule_file, parse_rule  # noqa: F401
from .run import run_rules  # noqa: F401
from .testing import run_rule_tests  # noqa: F401
