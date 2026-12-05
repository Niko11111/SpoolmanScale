#pragma once

#include <stddef.h>
#include <string.h>

// ============================================================
//  A LOCATION NAME AS THE PANEL AND THE LABEL SHOW IT
//
//  Spooly names a compartment after its parents, joined with a
//  middle dot: "Test · Fach 1". No font on the scale has U+00B7,
//  so it drew a box. For showing, every middle dot becomes a
//  slash: "Test / Fach 1". Only the copy for the eye changes;
//  what the scale writes back is the server's own name, since
//  any other spelling would be a different location there.
//  Pure logic: test/test_location_display.py.
// ============================================================

#define LOCATION_LEVEL_DOT   "\xC2\xB7"   // U+00B7, the separator Spooly uses
#define LOCATION_LEVEL_SHOWN '/'

// Copies `in` into `out` (n bytes, always NUL-terminated) with each middle dot
// shown as a slash. The slash is one byte for the dot's two, so the copy is
// never longer than the name; a name the room does not hold ends on a
// character boundary, the way utf8Cut() would cut it.
static inline void locationForDisplay(const char* in, char* out, size_t n) {
  if (!out || n == 0) return;
  out[0] = '\0';
  if (!in) return;
  const size_t dot_len = strlen(LOCATION_LEVEL_DOT);
  size_t o = 0;
  for (const unsigned char* p = (const unsigned char*)in; *p; ) {
    if (strncmp((const char*)p, LOCATION_LEVEL_DOT, dot_len) == 0) {
      if (o + 1 >= n) break;
      out[o++] = LOCATION_LEVEL_SHOWN;
      p += dot_len;
      continue;
    }
    size_t len = 1;
    if (p[0] >= 0xF0) len = 4;
    else if (p[0] >= 0xE0) len = 3;
    else if (p[0] >= 0xC0) len = 2;
    for (size_t i = 1; i < len; i++)
      if ((p[i] & 0xC0) != 0x80) { len = 1; break; }
    if (o + len >= n) break;
    memcpy(out + o, p, len);
    o += len;
    p += len;
  }
  out[o] = '\0';
}
