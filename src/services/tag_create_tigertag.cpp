#include "tag_create_tigertag.h"

#include <stdio.h>
#include <string.h>

#include "../app/app_state.h"
#include "tag_create_record.h"
#include "tag_tiger.h"
#include "tag_write.h"
#include "tigertag/tigertag_ids.h"

// What a TigerTag without a known brand is filed under, as an OpenSpool
// record without one is.
#define TIGER_VENDOR_GENERIC  "Generic"
// The aspect the filament databases treat as a maker's plain line.
#define TIGER_PLAIN_LINE      "Basic"
#define TIGER_DIAMETER_285_MM 2.85f

// The record of the tag on the reader, when it is a TigerTag the cache still
// describes as one: a tag written over since keeps its old record in
// tigerLastTag() until the next read.
static const TigerTag* tigerOnReader() {
  if (strlen(g_tag.uid_str) != TAG_UID_STR_LEN_NTAG) return nullptr;
  if (strcmp(tagCachedUid(), g_tag.uid_str) != 0) return nullptr;
  const TagInfo* ti = tagCachedInfo();
  if (!ti || strcmp(ti->fmt, "TigerTag") != 0) return nullptr;
  return tigerLastTag(g_tag.uid_str);
}

static uint32_t rgbOf(const uint8_t* c) {
  return ((uint32_t)c[0] << 16) | ((uint32_t)c[1] << 8) | c[2];
}

static void coloursFrom(const TigerTag& t, TagCreateInput* in) {
  snprintf(in->rgba, sizeof(in->rgba), "%02X%02X%02X%02X",
           t.rgba1[0], t.rgba1[1], t.rgba1[2], t.rgba1[3]);
  // A clear filament names no hue; 000000 would make it black.
  if (tigerIsClear(t)) { in->clear = true; return; }
  tagCreateAddColor(in, rgbOf(t.rgba1));
  if (tigerHasColour2(t)) tagCreateAddColor(in, rgbOf(t.rgb2));
  if (tigerHasColour3(t)) tagCreateAddColor(in, rgbOf(t.rgb3));
  if (in->color_count < 2) return;
  in->color_kind = tigerColourLayout(t) == TIGER_LAYOUT_GRADIENT ? TCK_GRADIENT : TCK_DUAL;
}

bool tagCreateInputFromTigerTag(TagCreateInput* in) {
  const TigerTag* t = tigerOnReader();
  if (!t || t->type_id != TIGER_TYPE_FILAMENT) return false;
  char product[sizeof(in->product)];
  tigerProductName(t->material_id, t->aspect1, product, sizeof(product));
  if (!product[0]) return false;   // a material the tables do not know

  in->names_known = false;
  in->names_optional = true;
  const char* brand = tigerBrandName(t->brand_id);
  snprintf(in->vendor, sizeof(in->vendor), "%s", brand ? brand : TIGER_VENDOR_GENERIC);
  tagCreateMaterialAndLine(product, in);
  snprintf(in->plain_line, sizeof(in->plain_line), "%s", TIGER_PLAIN_LINE);
  coloursFrom(*t, in);
  in->net_weight_g = tigerFullGrams(*t);
  in->diameter_mm = t->diameter_id == TIGER_DIAMETER_285 ? TIGER_DIAMETER_285_MM
                                                          : TAG_CREATE_DIAMETER_MM;
  in->temp_min = t->nozzle_min;
  in->temp_max = t->nozzle_max;
  in->dry_temp_c = t->dry_c;
  in->dry_hours = t->dry_h;
  // Found again by its UID, as every NTAG is.
  snprintf(in->link_id, sizeof(in->link_id), "%s", g_tag.uid_str);
  return true;
}
