#pragma once

#include <stddef.h>
#include <stdint.h>

// The TigerTag reference tables as the firmware carries them, generated into
// tigertag_ids_data.cpp by tools/tigertag_tables.py. Each array is sorted by
// id. Read them through tigertag_ids.h, not directly.

struct TigerMaterialRow {
  uint16_t    id;
  uint8_t     own_aspect;   // the aspect the material names itself, 0 for none
  const char* label;        // "PLA", "PETG-CF", "PLA Silk"
};

struct TigerBrandRow {
  uint16_t    id;
  const char* name;         // "eSUN", "Sunlu", "Jessie (Printed Solid)"
};

struct TigerAspectRow {
  uint8_t     id;
  uint8_t     colors;       // colours the aspect stands for: Bicolor 2, Tricolor 3
  const char* label;        // "Silk", "Matt"
};

extern const TigerMaterialRow TIGER_MATERIALS[];
extern const size_t TIGER_MATERIAL_COUNT;
extern const TigerBrandRow TIGER_BRANDS[];
extern const size_t TIGER_BRAND_COUNT;
extern const TigerAspectRow TIGER_ASPECTS[];
extern const size_t TIGER_ASPECT_COUNT;
