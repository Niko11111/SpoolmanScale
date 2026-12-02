#include "tigertag/tigertag_ids.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "tigertag/tigertag_ids_data.h"

// Spellings inventories use for an aspect the table spells differently.
struct AspectAlias {
  const char* name;
  const char* label;
};
static const AspectAlias ASPECT_ALIASES[] = {
  { "Matte", "Matt" },
};

// The row with this id in a table sorted by id, or null.
template <typename Row, typename Id>
static const Row* findById(const Row* rows, size_t count, Id id) {
  size_t lo = 0, hi = count;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    if (rows[mid].id == id) return &rows[mid];
    if (rows[mid].id < id) lo = mid + 1;
    else hi = mid;
  }
  return nullptr;
}

const char* tigerMaterialName(uint16_t id) {
  const TigerMaterialRow* r = findById(TIGER_MATERIALS, TIGER_MATERIAL_COUNT, id);
  return r ? r->label : nullptr;
}

const char* tigerBrandName(uint16_t id) {
  const TigerBrandRow* r = findById(TIGER_BRANDS, TIGER_BRAND_COUNT, id);
  return r ? r->name : nullptr;
}

const char* tigerAspectName(uint8_t id) {
  const TigerAspectRow* r = findById(TIGER_ASPECTS, TIGER_ASPECT_COUNT, id);
  return r ? r->label : nullptr;
}

uint8_t tigerMaterialOwnAspect(uint16_t id) {
  const TigerMaterialRow* r = findById(TIGER_MATERIALS, TIGER_MATERIAL_COUNT, id);
  return r ? r->own_aspect : TIGER_ASPECT_NONE;
}

uint8_t tigerAspectColors(uint8_t id) {
  const TigerAspectRow* r = findById(TIGER_ASPECTS, TIGER_ASPECT_COUNT, id);
  return r ? r->colors : 0;
}

// Whether word appears in text, case ignored ("Silk" in "PLA+ Silk").
static bool containsWord(const char* text, const char* word) {
  const size_t n = strlen(word);
  for (const char* p = text; *p; p++)
    if (strncasecmp(p, word, n) == 0) return true;
  return false;
}

void tigerProductName(uint16_t material_id, uint8_t aspect1, char* out, size_t out_size) {
  if (!out || !out_size) return;
  out[0] = '\0';
  const char* material = tigerMaterialName(material_id);
  if (!material) return;
  const char* aspect = aspect1 != tigerMaterialOwnAspect(material_id) ? tigerAspectName(aspect1) : nullptr;
  if (aspect && !containsWord(material, aspect)) snprintf(out, out_size, "%s %s", material, aspect);
  else snprintf(out, out_size, "%s", material);
}

uint16_t tigerMaterialId(const char* name) {
  if (!name || !*name) return TIGER_ID_NONE_16;
  for (size_t i = 0; i < TIGER_MATERIAL_COUNT; i++)
    if (strcasecmp(TIGER_MATERIALS[i].label, name) == 0) return TIGER_MATERIALS[i].id;
  return TIGER_ID_NONE_16;
}

// The longest material name an inventory hands over that is still split.
#define TIGER_NAME_MAX 48

bool tigerMaterialFromName(const char* name, uint16_t* material, uint8_t* aspect) {
  if (!name || !*name || !material || !aspect) return false;
  uint16_t id = tigerMaterialId(name);
  if (id != TIGER_ID_NONE_16) {
    *material = id;
    *aspect = tigerMaterialOwnAspect(id);
    return true;
  }
  const char* space = strrchr(name, ' ');
  const size_t head = space ? (size_t)(space - name) : 0;
  if (!space || head >= TIGER_NAME_MAX) return false;
  char base[TIGER_NAME_MAX];
  snprintf(base, sizeof(base), "%.*s", (int)head, name);
  id = tigerMaterialId(base);
  const uint8_t a = tigerAspectId(space + 1);
  if (id == TIGER_ID_NONE_16 || a == TIGER_ASPECT_NONE) return false;
  *material = id;
  *aspect = a;
  return true;
}

uint8_t tigerWritableAspect(uint16_t material_id, uint8_t aspect1) {
  if (tigerAspectColors(aspect1) <= 1) return aspect1;
  const uint8_t own = tigerMaterialOwnAspect(material_id);
  return tigerAspectColors(own) <= 1 ? own : TIGER_ASPECT_NONE;
}

uint16_t tigerBrandId(const char* name) {
  if (!name || !*name) return TIGER_ID_NONE_16;
  for (size_t i = 0; i < TIGER_BRAND_COUNT; i++)
    if (strcasecmp(TIGER_BRANDS[i].name, name) == 0) return TIGER_BRANDS[i].id;
  return TIGER_ID_NONE_16;
}

uint8_t tigerAspectId(const char* name) {
  if (!name || !*name) return TIGER_ASPECT_NONE;
  for (const AspectAlias& a : ASPECT_ALIASES)
    if (strcasecmp(a.name, name) == 0) name = a.label;
  for (size_t i = 0; i < TIGER_ASPECT_COUNT; i++)
    if (strcasecmp(TIGER_ASPECTS[i].label, name) == 0) return TIGER_ASPECTS[i].id;
  return TIGER_ASPECT_NONE;
}
