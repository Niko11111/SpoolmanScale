#pragma once

#include <string.h>
#include <strings.h>

// Which row of the drying reminder's material list a spool's material counts
// under. Pure logic, tested by test/test_drying_material.py.
//
// A material matches a row when it starts with the row's name ("PLA Matte"
// is PLA, "PETG-CF" is PETG), and the longest match wins. A few materials
// start like a row they do not belong to; they get a prefix of their own that
// points at the right row and, being longer, beats the short one.

struct DryMaterialAlias {
  const char* prefix;
  const char* row;
};

// PCTG is a copolyester like PETG, not a polycarbonate, but as a prefix "PC"
// claimed it. FilaMan's material presets count it with PETG as well.
static const DryMaterialAlias DRY_MAT_ALIASES[] = {
  { "PCTG", "PETG" },
};
static const int DRY_MAT_ALIAS_COUNT = (int)(sizeof(DRY_MAT_ALIASES) / sizeof(DRY_MAT_ALIASES[0]));

static inline bool dryMaterialStartsWith(const char* material, const char* prefix) {
  return strncasecmp(material, prefix, strlen(prefix)) == 0;
}

static inline int dryMaterialRow(const char* const* rows, int count, const char* name) {
  for (int i = 0; i < count; i++)
    if (strcasecmp(rows[i], name) == 0) return i;
  return -1;
}

// The index into rows, or -1 when no row fits.
static inline int dryMaterialIndex(const char* material, const char* const* rows, int count) {
  if (!material || !material[0]) return -1;
  int best = -1;
  size_t best_len = 0;
  for (int i = 0; i < count; i++) {
    const size_t len = strlen(rows[i]);
    if (len > best_len && dryMaterialStartsWith(material, rows[i])) {
      best = i;
      best_len = len;
    }
  }
  for (int a = 0; a < DRY_MAT_ALIAS_COUNT; a++) {
    const size_t len = strlen(DRY_MAT_ALIASES[a].prefix);
    if (len <= best_len || !dryMaterialStartsWith(material, DRY_MAT_ALIASES[a].prefix)) continue;
    const int row = dryMaterialRow(rows, count, DRY_MAT_ALIASES[a].row);
    if (row < 0) continue;
    best = row;
    best_len = len;
  }
  return best;
}
