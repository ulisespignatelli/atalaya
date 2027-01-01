"""Detección por proceso físico: invariantes como código sobre series de tiempo."""
from .invariants import InvariantError, load_invariants, parse_invariants  # noqa: F401
from .learn import learn_invariants  # noqa: F401
from .run import run_invariants  # noqa: F401
from .series import SeriesError, load_series  # noqa: F401
