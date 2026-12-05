"""Check the verdict rules of tools/spooly_api_check.py: when a value counts as
stored, and which outcome fails the run or is only reported as a change."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
from spooly_api_check import (CHANGED, DROPPED, FAIL, OK, STORED,  # noqa: E402
                              compare_snapshots, field_verdict, values_match)

# Weights may come back rounded, extra values JSON-quoted, times with milliseconds.
assert values_match(432, 432.0)
assert values_match(432, 432.4)
assert not values_match(432, 433)
assert values_match('"2026-12-02T16:22:42Z"', '"2026-12-02T16:22:42.000Z"')
assert values_match("Keller", "Keller")
assert not values_match("Keller", "Test · Fach 1")
assert values_match(None, None)
assert not values_match(12.34, None)

# A field the scale needs that the server drops fails the run; a field known to
# be dropped that now sticks is only news.
assert field_verdict(STORED, 500, 500) == OK
assert field_verdict(STORED, 500, None) == FAIL
assert field_verdict(DROPPED, "2026-12-02T16:22:42Z", None) == OK
assert field_verdict(DROPPED, "2026-12-02T16:22:42Z", "2026-12-02T16:22:42Z") == CHANGED

# Two runs: only checks whose verdict moved, including ones that came or went.
old = {"a": {"verdict": OK}, "b": {"verdict": CHANGED}, "gone": {"verdict": OK}}
new = {"a": {"verdict": OK}, "b": {"verdict": OK}, "new": {"verdict": FAIL}}
assert compare_snapshots(old, new) == [("b", CHANGED, OK), ("gone", OK, "-"), ("new", "-", FAIL)]

print("spooly check rules: ok")
