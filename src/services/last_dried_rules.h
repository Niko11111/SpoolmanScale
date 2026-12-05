#pragma once

#include <stddef.h>
#include <string.h>

// One drying date as a server stored it, brought into the form isoDayLocal()
// reads. Pure logic: no Arduino, no JSON, so a host test can run it
// (test/test_last_dried.py).

// Big enough for "2026-10-06T22:07:00.000000Z".
#define LAST_DRIED_ISO_MAX  32

// Whether the time part after 'T' names a zone: a Z, or an offset such as
// "+02:00". A '-' before the T belongs to the date and does not count.
inline bool lastDriedNamesZone(const char* t) {
  return strchr(t, 'Z') || strchr(t, '+') || strchr(t, '-');
}

// raw as a server stored it, in the form isoDayLocal() reads: surrounding
// quotes removed (Spoolman JSON-encodes extra values), and a Z added to a
// date-time that names no zone. A bare date is passed through. Empty out
// when raw is null, empty, or the JSON text null - Spooly sends that for a
// spool never dried, and shown as a date it would read "null".
inline void lastDriedUtc(const char* raw, char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  out[0] = '\0';
  if (!raw) return;

  size_t len = strlen(raw);
  if (len >= 2 && raw[0] == '"' && raw[len - 1] == '"') { raw++; len -= 2; }
  if (len == 0) return;
  if (len == 4 && strncmp(raw, "null", 4) == 0) return;
  if (len >= out_size) len = out_size - 1;
  memcpy(out, raw, len);
  out[len] = '\0';

  const char* t = strchr(out, 'T');
  if (!t || lastDriedNamesZone(t)) return;
  if (len + 1 < out_size) {
    out[len]     = 'Z';
    out[len + 1] = '\0';
  }
}

// Comparing two drying dates as instants. The same instant comes back in
// different shapes: the scale writes "...:49.000Z", FilaMan answers "...:49Z",
// an imported value may carry "+02:00". As plain text those sort wrongly, and
// a move that thinks the older date is the later one is made again on every
// scan, each time leaving an entry in the spool's history.

#define LAST_DRIED_SECONDS_PER_DAY  86400LL

// The digits s[0..n) as a number, false when one is not a digit.
inline bool lastDriedDigits(const char* s, int n, int* out) {
  int v = 0;
  for (int i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (s[i] - '0');
  }
  *out = v;
  return true;
}

// Days since 1970-01-01 of a calendar date (Howard Hinnant's days_from_civil).
inline long long lastDriedDays(int y, int m, int d) {
  y -= (m <= 2);
  const int era = (y >= 0 ? y : y - 399) / 400;
  const int yoe = y - era * 400;
  const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return (long long)era * 146097 + doe - 719468;
}

// Seconds the zone after the time is ahead of UTC: Z or nothing is UTC, else
// +hh:mm or -hh:mm. False for anything else.
inline bool lastDriedZone(const char* z, long long* out) {
  *out = 0;
  if (z[0] == '\0' || (z[0] == 'Z' && z[1] == '\0')) return true;
  if (z[0] != '+' && z[0] != '-') return false;
  int h = 0, m = 0;
  if (!lastDriedDigits(z + 1, 2, &h) || z[3] != ':' || !lastDriedDigits(z + 4, 2, &m)) return false;
  *out = (z[0] == '-' ? -1 : 1) * (h * 3600LL + m * 60LL);
  return true;
}

// "YYYY-MM-DD", or that plus "THH:MM:SS", an optional fraction and a zone, as
// seconds since 1970 in UTC. date_only tells a bare date. False for any other
// shape, so a word typed into the field is never taken for a date.
inline bool lastDriedParse(const char* s, long long* secs, bool* date_only) {
  int y = 0, mo = 0, d = 0;
  if (!s || !lastDriedDigits(s, 4, &y) || s[4] != '-' || !lastDriedDigits(s + 5, 2, &mo) ||
      s[7] != '-' || !lastDriedDigits(s + 8, 2, &d) || mo < 1 || mo > 12 || d < 1 || d > 31) {
    return false;
  }
  *date_only = (s[10] == '\0');
  *secs = lastDriedDays(y, mo, d) * LAST_DRIED_SECONDS_PER_DAY;
  if (*date_only) return true;

  int h = 0, mi = 0, se = 0;
  if (s[10] != 'T' || !lastDriedDigits(s + 11, 2, &h) || s[13] != ':' ||
      !lastDriedDigits(s + 14, 2, &mi) || s[16] != ':' || !lastDriedDigits(s + 17, 2, &se)) {
    return false;
  }
  const char* z = s + 19;
  if (*z == '.') {
    z++;
    while (*z >= '0' && *z <= '9') z++;
  }
  long long ahead = 0;
  if (!lastDriedZone(z, &ahead)) return false;
  *secs += h * 3600LL + mi * 60LL + se - ahead;
  return true;
}

// Whether a names a later moment than b, both as lastDriedUtc() leaves them.
// A value that is no date is never later, and any date is later than one
// that is missing or no date. A bare date against a moment compares the
// (UTC) day only, so the same day is not later either way.
inline bool lastDriedLater(const char* a, const char* b) {
  long long sa = 0, sb = 0;
  bool da = false, db = false;
  if (!lastDriedParse(a, &sa, &da)) return false;
  if (!lastDriedParse(b, &sb, &db)) return true;
  if (da || db) {
    return sa / LAST_DRIED_SECONDS_PER_DAY > sb / LAST_DRIED_SECONDS_PER_DAY;
  }
  return sa > sb;
}

// Whether s is a drying date at all, in one of the shapes lastDriedParse()
// reads. A word someone typed into the field is not, and is left alone.
inline bool lastDriedValid(const char* s) {
  long long secs = 0;
  bool date_only = false;
  return lastDriedParse(s, &secs, &date_only);
}
