// The TigerTag record on an NTAG: read off the pages, turned into the fields
// the tag view and the web page show, and kept for "New from tag"
// (services/tag_tiger.h). The record itself is tigertag/tigertag_tag.cpp.
#include "tag_write.h"

#include <stdio.h>
#include <string.h>

#include "app/app_state.h"
#include "hardware/sd_logger.h"
#include "services/drying_sync.h"
#include "services/material_family.h"
#include "services/tag_tiger.h"
#include "services/tag_write_internal.h"
#include "services/text_util.h"
#include "tigertag/tigertag_ids.h"
#include "lang.h"

using namespace tagw;

// Tag diameters in hundredths of a millimetre.
#define TIGER_DIA_175_X100     175
#define TIGER_DIA_285_X100     285

static TigerTag s_last;
static char     s_last_uid[sizeof(g_tag.uid_str)] = "";

const TigerTag* tigerLastTag(const char* uid) {
  if (!uid || !uid[0] || strcmp(uid, s_last_uid) != 0) return nullptr;
  return &s_last;
}

bool tagOnReaderIsMakersTiger() {
  if (!tag_present || tagCachedKindCode() != TAG_KIND_NTAG) return false;
  if (strcmp(tagCachedUid(), g_tag.uid_str) != 0) return false;
  const TagInfo* ti = tagCachedInfo();
  return ti && strcmp(ti->fmt, "TigerTag") == 0 && ti->spool_id <= 0;
}

// The colour rules are the record's own (tigerIsClear(), tigerHasColour2()),
// shared with "New from tag".
static void coloursToInfo(const TigerTag& t, TagInfo* ti) {
  ti->has_color = !tigerIsClear(t);
  ti->r = t.rgba1[0]; ti->g = t.rgba1[1]; ti->b = t.rgba1[2];
  ti->has_color2 = tigerHasColour2(t);
  ti->r2 = t.rgb2[0]; ti->g2 = t.rgb2[1]; ti->b2 = t.rgb2[2];
  ti->has_color3 = tigerHasColour3(t);
  ti->r3 = t.rgb3[0]; ti->g3 = t.rgb3[1]; ti->b3 = t.rgb3[2];
}

// The aspects as words, without the one the material names by itself: PLA is
// "Basic" anyway, ABS-CF is "Carbon" anyway.
static void aspectsText(const TigerTag& t, char* out, size_t out_len) {
  out[0] = '\0';
  const uint8_t own = tigerMaterialOwnAspect(t.material_id);
  const uint8_t ids[2] = { t.aspect1, t.aspect2 };
  for (uint8_t id : ids) {
    const char* name = id != own ? tigerAspectName(id) : nullptr;
    if (!name) continue;
    const size_t n = strlen(out);
    snprintf(out + n, out_len - n, "%s%s", n ? ", " : "", name);
  }
}

// The print data, which only a filament tag carries: a resin tag uses the
// same bytes for mixing, curing and washing.
static void filamentToInfo(const TigerTag& t, TagInfo* ti) {
  ti->et_lo = t.nozzle_min; ti->et_hi = t.nozzle_max;
  ti->bed_lo = t.bed_min;   ti->bed_hi = t.bed_max;
  ti->dry_c = t.dry_c;      ti->dry_h = t.dry_h;
  ti->dia_x100 = t.diameter_id == TIGER_DIAMETER_175 ? TIGER_DIA_175_X100
               : t.diameter_id == TIGER_DIAMETER_285 ? TIGER_DIA_285_X100 : 0;
}

void tagw::tigerToInfo(const TigerTag& t, TagInfo* ti) {
  memset(ti, 0, sizeof(*ti));
  snprintf(ti->fmt, sizeof(ti->fmt), "TigerTag");
  // Unknown ids stay empty: "#47930" or "Generic" would reach a backend as a
  // maker's name (the FilaMan scan, the mismatch check, the main screen).
  const char* brand = tigerBrandName(t.brand_id);
  const char* material = tigerMaterialName(t.material_id);
  utf8Cut(brand ? brand : "", sizeof(ti->brand) - 1, ti->brand, sizeof(ti->brand));
  utf8Cut(material ? material : "", sizeof(ti->material) - 1, ti->material, sizeof(ti->material));
  coloursToInfo(t, ti);
  if (t.type_id == TIGER_TYPE_FILAMENT) {
    filamentToInfo(t, ti);
    aspectsText(t, ti->props, sizeof(ti->props));
  } else {
    snprintf(ti->props, sizeof(ti->props), "%s",
             T(t.type_id == TIGER_TYPE_RESIN ? STR_TT_TYPE_RESIN : STR_TT_TYPE_OTHER));
  }
  ti->weight_g = tigerFullGrams(t);
  uint16_t left = 0;
  if (ti->weight_g && tigerRemainingGrams(t, &left)) {
    ti->has_consumed = true;
    ti->consumed_g = ti->weight_g - left;
  }
  tigerStampDate(t.stamp, ti->prod_date, sizeof(ti->prod_date));
  if (t.kind == TIGER_PLUS && t.product_id != TIGER_PRODUCT_NONE)
    snprintf(ti->code, sizeof(ti->code), "%lu", (unsigned long)t.product_id);
  ti->spool_id = tigerOwnSpoolId(t.message);
  snprintf(ti->message, sizeof(ti->message), "%s", t.message);
}

// The record as the tag page's raw view and the log show it, ids included so
// a tag whose names the tables lack can still be looked up.
static void rawJson(const TigerTag& t, const TagInfo& ti, char* raw, size_t raw_len) {
  snprintf(raw, raw_len,
    "{\"format\":\"%s\",\"product\":%lu,\"material\":%u,\"aspect\":[%u,%u],\"type\":%u,"
    "\"diameter\":%u,\"brand\":%u,\"rgba\":\"%02X%02X%02X%02X\",\"measure\":%lu,\"unit\":%u,"
    "\"nozzle\":\"%u-%u\",\"dry\":\"%u/%u\",\"bed\":\"%u-%u\",\"stamp\":%lu,\"index\":\"%u/%u\","
    "\"td\":%u,\"available\":%lu,\"names\":\"%s|%s|%s\"}",
    t.kind == TIGER_PLUS ? "TigerTag+" : "TigerTag", (unsigned long)t.product_id,
    t.material_id, t.aspect1, t.aspect2, t.type_id, t.diameter_id, t.brand_id,
    t.rgba1[0], t.rgba1[1], t.rgba1[2], t.rgba1[3], (unsigned long)t.measure, t.unit_id,
    t.nozzle_min, t.nozzle_max, t.dry_c, t.dry_h, t.bed_min, t.bed_max,
    (unsigned long)t.stamp, t.tag_index, t.tag_count, t.td_x10, (unsigned long)t.available,
    ti.brand, ti.material, ti.props);
}

// The 80 data bytes as hex, for the log: the reference a decoder can be
// checked against once a real maker's tag has been on the reader. In two
// lines of ten pages, since the session log keeps 160 characters a line and
// would cut page 0x17, the remaining weight, off one line of all twenty.
#define TIGER_LOG_PAGES_PER_LINE 10
static void logPages(const uint8_t data[TIGER_DATA_BYTES]) {
  constexpr size_t LINE_BYTES = TIGER_LOG_PAGES_PER_LINE * NTAG_BYTES_PER_PAGE;
  static_assert(TIGER_DATA_PAGES % TIGER_LOG_PAGES_PER_LINE == 0, "whole lines");
  for (uint8_t first = 0; first < TIGER_DATA_PAGES; first += TIGER_LOG_PAGES_PER_LINE) {
    char hex[2 * LINE_BYTES + 1];
    const uint8_t* line = data + first * NTAG_BYTES_PER_PAGE;
    for (size_t i = 0; i < LINE_BYTES; i++) snprintf(hex + 2 * i, 3, "%02X", line[i]);
    logSDf("Tag: tiger pages %02X-%02X %s", TIGER_FIRST_PAGE + first,
           TIGER_FIRST_PAGE + first + TIGER_LOG_PAGES_PER_LINE - 1, hex);
  }
}

bool tagw::describeTiger(char* out, size_t out_len, TagInfo* ti, char* raw, size_t raw_len) {
  uint8_t data[TIGER_DATA_BYTES] = {0};
  TigerTag t;
  // A short read is not a record: nothing cached, the next poll reads again.
  if (!readPages(TIGER_FIRST_PAGE, TIGER_DATA_PAGES, data) || !tigerDecode(data, &t)) return false;
  TagInfo info;
  tigerToInfo(t, &info);
  if (ti) *ti = info;
  rawJson(t, info, raw, raw_len);
  snprintf(out, out_len, "%s: %s %s, #%02X%02X%02X, %ug",
           t.kind == TIGER_PLUS ? "TigerTag+" : "TigerTag", info.brand, info.material,
           info.r, info.g, info.b, (unsigned)info.weight_g);
  logPages(data);
  // The record line the read logs is cut before its last fields; these are
  // the ones a test looks for.
  logSDf("Tag: tiger available %lu, dry %u/%u, stamp %lu, message '%s'",
         (unsigned long)t.available, t.dry_c, t.dry_h, (unsigned long)t.stamp, t.message);
  s_last = t;
  // The tag the poll has selected, which is the one these pages came from.
  snprintf(s_last_uid, sizeof(s_last_uid), "%s", g_tag.uid_str);
  return true;
}

// ---- Writing --------------------------------------------------------------

// What a spool without a weight on file is written as, as for ACE.
#define TIGER_DEFAULT_NET_G   1000
// Pages a write touches: page 4 blanked, 5 to 0x17, the signature area
// zeroed, page 4 again.
#define TIGER_SIG_PAGES       (TIGER_LAST_PAGE - TIGER_FIRST_SIG_PAGE + 1)
#define TIGER_PAGES_WRITTEN   (1 + (TIGER_DATA_PAGES - 1) + TIGER_SIG_PAGES + 1)

// Material and first aspect from the spool's material name, then by its
// family ("PLA+ HF" is PLA), else "none".
static void materialFor(const char* name, TigerTag* t) {
  if (tigerMaterialFromName(name, &t->material_id, &t->aspect1)) {
    t->aspect1 = tigerWritableAspect(t->material_id, t->aspect1);
    return;
  }
  const MatFamily* fam = matchFamily(name);
  t->material_id = fam ? tigerMaterialId(fam->name) : TIGER_ID_NONE_16;
  t->aspect1 = TIGER_ASPECT_NONE;
}

void tagw::buildTiger(JsonObjectConst sp, int spool_id, TigerTag* t) {
  memset(t, 0, sizeof(*t));
  // Temperatures, weight, colour, brand and material as every other record
  // takes them from the spool.
  AceFields f;
  buildAce(sp, &f);
  t->kind = TIGER_V1;
  t->product_id = TIGER_PRODUCT_NONE;   // official product ids are TigerTag's to give
  materialFor(f.material, t);
  t->type_id = TIGER_TYPE_FILAMENT;
  // BamBuddy names no diameter, which leaves 1.75 mm.
  t->diameter_id = tigerDiameterId(sp["filament"]["diameter"] | 0.0f);
  // Unknown vendors are "Generic" by the spec; buildAce() says so already.
  t->brand_id = tigerBrandId(sp["filament"]["vendor"]["name"] | "");
  t->rgba1[0] = f.r; t->rgba1[1] = f.g; t->rgba1[2] = f.b; t->rgba1[3] = 0xFF;
  const float net = sp["filament"]["weight"] | 0.0f;
  t->measure = net > 0 ? (uint32_t)(net + 0.5f) : TIGER_DEFAULT_NET_G;
  t->unit_id = TIGER_UNIT_G;
  t->nozzle_min = f.et_lo;  t->nozzle_max = f.et_hi;
  t->bed_min = (uint8_t)(f.bed_lo > 255 ? 255 : f.bed_lo);
  t->bed_max = (uint8_t)(f.bed_hi > 255 ? 255 : f.bed_hi);
  // The drying the backend holds; none leaves 0, which the spec reads as
  // not known.
  int dry_c = 0, dry_h = 0;
  if (dryingParse(dryingTextOf(sp), &dry_c, &dry_h)) {
    t->dry_c = (uint8_t)(dry_c > UINT8_MAX ? UINT8_MAX : dry_c);
    t->dry_h = (uint8_t)(dry_h > UINT8_MAX ? UINT8_MAX : dry_h);
  }
  // The spool's own registration day with its id, not the time of the
  // write: stable across a rewrite and the same on a second tag of the spool,
  // as the spec wants of twins. 0 when the backend names none.
  t->stamp = tigerSpoolStamp(tigerStampFromIso(sp["registered"] | ""), spool_id);
  const float left = sp["remaining_weight"] | -1.0f;
  t->available = left > 0 ? tigerClampAvailable((uint32_t)(left + 0.5f), t->measure) : 0;
  tigerOwnMessage(spool_id, t->message, sizeof(t->message));
}

// The signature pages read back as zero: an acknowledged write that did not
// stick would leave an old signature beside the new record.
static bool signatureCleared() {
  uint8_t sig[TIGER_SIG_PAGES * NTAG_BYTES_PER_PAGE];
  if (!readPages(TIGER_FIRST_SIG_PAGE, TIGER_SIG_PAGES, sig)) return false;
  for (uint8_t b : sig)
    if (b) return false;
  return true;
}

bool tagw::writeTiger(const TigerTag& t) {
  // Fixed pages up to 0x27: on a smaller chip (NTAG210/212, Ultralight) those
  // are configuration and password pages, and zeroing them locks the tag.
  // A blank capability container gives no size, and no size is no write.
  const uint16_t bytes = tagUserBytes();
  if (bytes < TIGER_TAG_BYTES) {
    if (!bytes) tagWriteFail(TW_ERR_SPACE, "Tag reports no size. Format it as NDEF once, then retry");
    else tagWriteFail(TW_ERR_SPACE, "TigerTag needs %u bytes, this tag holds %u",
                      (unsigned)TIGER_TAG_BYTES, (unsigned)bytes);
    return false;
  }
  uint8_t data[TIGER_DATA_BYTES];
  tigerEncode(t, data);
  const uint8_t zero[NTAG_BYTES_PER_PAGE] = {0};
  progressBegin(TIGER_PAGES_WRITTEN);
  // Page 4 is blanked first and written last, as for ACE: a spool lifted
  // mid-write leaves a tag that reads as unknown, not as a plausible record.
  if (!wrPage(TIGER_FIRST_PAGE, zero)) return false;
  for (uint8_t i = 1; i < TIGER_DATA_PAGES; i++)
    if (!wrPage(TIGER_FIRST_PAGE + i, data + i * NTAG_BYTES_PER_PAGE)) return false;
  // A maker's signature does not cover a record written here; left standing
  // it would read as a forged one.
  for (uint8_t p = TIGER_FIRST_SIG_PAGE; p <= TIGER_LAST_PAGE; p++)
    if (!wrPage(p, zero)) return false;
  if (!wrPage(TIGER_FIRST_PAGE, data)) return false;
  uint8_t back[TIGER_DATA_BYTES];
  if (!readPages(TIGER_FIRST_PAGE, TIGER_DATA_PAGES, back) || memcmp(back, data, sizeof(back)) != 0 ||
      !signatureCleared()) {
    tagWriteFail(TW_ERR_WRITE, "TigerTag read back differs - keep the tag still on the reader");
    return false;
  }
  return true;
}

void tagw::previewTiger(JsonObjectConst sp, int spool_id, TagInfo* info, char* out, size_t out_len) {
  TigerTag t;
  buildTiger(sp, spool_id, &t);
  TagInfo ti;
  tigerToInfo(t, &ti);
  if (info) *info = ti;
  snprintf(out, out_len, "TigerTag: %s %s, #%02X%02X%02X, %ug",
           ti.brand, ti.material, ti.r, ti.g, ti.b, (unsigned)ti.weight_g);
}
