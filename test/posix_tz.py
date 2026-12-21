"""A POSIX TZ string evaluator for the host tests (services/time_zones.cpp).

The firmware hands these strings to newlib's tzset(), so two questions matter:
does newlib read the string the way it is meant, and does it describe the
zone. parse() answers the first with newlib's own limits, transitions() and
offset_at() the second.

Only the forms the table and tzdata's footers use are read: a name (letters,
or anything in angle brackets), an offset [+-]h[:mm[:ss]], an optional DST
name with an optional offset, and two Mm.w.d rules with an optional time.
"""
import calendar
import re
import time

SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400
# newlib reads names of 3 to 10 characters (TZNAME_MIN/TZNAME_MAX in
# tzset_r.c) and the hour of a rule with "%hu": a minus sign there is not
# refused but read as 65535 hours.
NEWLIB_NAME_MIN = 3
NEWLIB_NAME_MAX = 10
DEFAULT_RULE_TIME_S = 2 * SECONDS_PER_HOUR

_NAME = re.compile(r"<([-+0-9A-Za-z]+)>|([A-Za-z]+)")
_OFFSET = re.compile(r"([-+]?)(\d+)(?::(\d+))?(?::(\d+))?")
_RULE = re.compile(r"M(\d+)\.(\d+)\.(\d+)(?:/([-+]?)(\d+)(?::(\d+))?(?::(\d+))?)?")


class TzError(ValueError):
    pass


def _seconds(sign, h, m, s):
    total = int(h) * SECONDS_PER_HOUR + int(m or 0) * 60 + int(s or 0)
    return -total if sign == "-" else total


def _name(text, pos):
    m = _NAME.match(text, pos)
    if not m:
        raise TzError(f"no zone name at {pos} in {text!r}")
    name = m.group(1) or m.group(2)
    if not NEWLIB_NAME_MIN <= len(name) <= NEWLIB_NAME_MAX:
        raise TzError(f"name {name!r} in {text!r} is outside newlib's 3 to 10 characters")
    return name, m.end()


def _rule(text, pos, newlib):
    m = _RULE.match(text, pos)
    if not m:
        raise TzError(f"no Mm.w.d rule at {pos} in {text!r}")
    month, week, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 <= month <= 12 and 1 <= week <= 5 and 0 <= day <= 6):
        raise TzError(f"rule out of range in {text!r}")
    if m.group(5) is None:
        time_s = DEFAULT_RULE_TIME_S
    else:
        if newlib and m.group(4) == "-":
            raise TzError(f"negative rule time in {text!r}: newlib reads it as 65535 hours")
        time_s = _seconds(m.group(4), m.group(5), m.group(6), m.group(7))
    return (month, week, day, time_s), m.end()


def parse(text, newlib=True):
    """Returns (std_utc_offset_s, dst_utc_offset_s or None, start, end).
    Offsets are east of UTC (Berlin +3600), the opposite sign of the string."""
    std_name, pos = _name(text, 0)
    m = _OFFSET.match(text, pos)
    if not m:
        raise TzError(f"no offset in {text!r}")
    std = -_seconds(*m.groups())
    pos = m.end()
    if pos == len(text):
        return std, None, None, None
    _, pos = _name(text, pos)
    dst = std + SECONDS_PER_HOUR
    m = _OFFSET.match(text, pos)
    if m and m.group(2):
        dst = -_seconds(*m.groups())
        pos = m.end()
    if pos == len(text):
        raise TzError(f"DST without rules in {text!r}: newlib would use the US rules of its own")
    if text[pos] != ",":
        raise TzError(f"unexpected {text[pos:]!r} in {text!r}")
    start, pos = _rule(text, pos + 1, newlib)
    if pos >= len(text) or text[pos] != ",":
        raise TzError(f"second rule missing in {text!r}")
    end, pos = _rule(text, pos + 1, newlib)
    if pos != len(text):
        raise TzError(f"trailing {text[pos:]!r} in {text!r}")
    return std, dst, start, end


def _rule_day(year, rule):
    """Days since the epoch of the rule's date: week 5 means the last."""
    month, week, weekday, _ = rule
    first_wd = (calendar.weekday(year, month, 1) + 1) % 7      # 0 = Sunday, as POSIX
    day = 1 + (weekday - first_wd) % 7 + (week - 1) * 7
    last = calendar.monthrange(year, month)[1]
    while day > last:
        day -= 7
    return calendar.timegm((year, month, day, 0, 0, 0)) // SECONDS_PER_DAY


def transitions(text, first_year, last_year, newlib=False):
    """[(utc_instant, utc_offset_after)] for the years given, in order."""
    std, dst, start, end = parse(text, newlib)
    if dst is None:
        return []
    out = []
    for year in range(first_year, last_year + 1):
        # A rule's time is local time in the offset in force before it.
        on = _rule_day(year, start) * SECONDS_PER_DAY + start[3] - std
        off = _rule_day(year, end) * SECONDS_PER_DAY + end[3] - dst
        out += [(on, dst), (off, std)]
    return sorted(out)


def offset_at(text, instant):
    std, dst, _, _ = parse(text, newlib=False)
    if dst is None:
        return std
    year = time.gmtime(instant).tm_year
    current = None
    for t, off in transitions(text, year - 1, year + 1):
        if t <= instant:
            current = off
    return current if current is not None else std


def same_behaviour(a, b, first_year, last_year):
    """Whether two strings give every instant of the years the same offset."""
    if transitions(a, first_year, last_year) != transitions(b, first_year, last_year):
        return False
    probe = calendar.timegm((first_year, 1, 15, 12, 0, 0))
    return offset_at(a, probe) == offset_at(b, probe)
