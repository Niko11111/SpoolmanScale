// The remaining weight onto the TigerTag on the reader, page 0x17 ("Measure
// Available"), after the backend took a weight for its spool. Parked by the
// weight send, carried out by the loop; the NFC bus is the loop's.
//
// Only that one page is written, so a maker's signature stays valid (it
// covers the UID and pages 4 and 5). Which tags: g_tiger_write_weight, off,
// only tags this scale wrote for that very spool, or every TigerTag.
#include "tag_write.h"

#include <ArduinoJson.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "app/app_state.h"
#include "app/id_spool.h"
#include "hardware/nfc.h"
#include "hardware/sd_logger.h"
#include "services/backend_api.h"
#include "services/tag_tiger.h"
#include "services/tag_write_internal.h"
#include "services/tare_chain.h"
#include "services/user_options.h"
#include "lang.h"

using namespace tagw;

namespace {
constexpr uint8_t  ATTEMPTS = 4;
constexpr uint32_t ATTEMPT_GAP_MS = 750;
constexpr int      ATTEMPT_RETRY = -1;
// How long a select waits for the tag. Short: it is on the pad or it is not.
constexpr uint16_t SELECT_TIMEOUT_MS = 150;
// A reading above the tag's full weight by more than this is the spool's
// gross weight, not what is left on it.
constexpr uint32_t OVER_FULL_TOLERANCE_G = 50;
constexpr uint8_t  NTAG_UID_BYTES = 7;
// The page of the measure and its unit.
constexpr uint8_t  TIGER_PAGE_MEASURE = 0x09;
constexpr uint8_t  UNIT_BYTE = 3;
}

static bool     s_pending = false;
static char     s_uid[sizeof(g_tag.uid_str)] = "";
static uint32_t s_grams = 0;
static int      s_spool = 0;
static bool     s_check_binding = false;
// The tag was off the reader at the last attempt: what to report when the
// attempts run out, rather than a broken-off write.
static bool     s_was_gone = false;
static uint8_t  s_attempts = 0;
static uint32_t s_next_ms = 0;

// The TigerTag the cache describes for the tag on the reader, or null.
static const TigerTag* tigerOnPad() {
  if (!tag_present || strcmp(tagCachedUid(), g_tag.uid_str) != 0) return nullptr;
  const TagInfo* ti = tagCachedInfo();
  if (!ti || strcmp(ti->fmt, "TigerTag") != 0) return nullptr;
  return tigerLastTag(g_tag.uid_str);
}

// Why this weight does not go onto this tag, or null when it may. own is the
// spool id in the tag's message, 0 for a maker's tag.
static const char* refusal(const TigerTag& t, int own, float remaining_g) {
  if (t.type_id != TIGER_TYPE_FILAMENT) return "not a filament tag";
  if (t.unit_id != TIGER_UNIT_G) return "its quantity is not in grams";
  if (sm_tare_source == TARE_NONE) return "no empty-spool weight known, the reading is gross";
  if (remaining_g > (float)(t.measure + OVER_FULL_TOLERANCE_G)) return "more than the tag's full weight";
  if (own > 0 && own != sm_id) return "the tag was written for another spool";
  if (own == 0 && g_tiger_write_weight != TIGER_WEIGHT_ALL) return "a maker's tag, and only own tags are written";
  return nullptr;
}

void tagTigerWeightPark(float remaining_g) {
  if (g_tiger_write_weight == TIGER_WEIGHT_OFF) return;
  // A spool picked by its number is not the one the tag belongs to.
  if (idSpoolActive() || !isfinite(remaining_g) || sm_id <= 0) return;
  const TigerTag* t = tigerOnPad();
  if (!t) return;
  const int own = tigerOwnSpoolId(t->message);
  if (const char* why = refusal(*t, own, remaining_g)) {
    logSDf("Tiger: weight not written to %s: %s", g_tag.uid_str, why);
    return;
  }
  s_pending = true;
  snprintf(s_uid, sizeof(s_uid), "%s", g_tag.uid_str);
  s_grams = remaining_g > 0 ? tigerClampAvailable((uint32_t)lroundf(remaining_g), t->measure) : 0;
  s_spool = sm_id;
  // A maker's tag names no spool: whether it is this one's, the spool says.
  s_check_binding = own == 0;
  s_attempts = 0;
  s_was_gone = false;
  s_next_ms = millis();
}

// The spool still names the tag. Asked once: a server that does not answer
// is not asked again, each try would hold the loop for its whole timeout.
static int checkBinding() {
  JsonDocument doc;
  const int code = backendGetSpoolJson(backendBaseUrl(), s_spool, doc);
  if (code != 200 || doc.isNull()) {
    logSDf("Tiger: spool %d not fetched (HTTP %d), its tag is not written", s_spool, code);
    return STR_OPTW_FAIL_WRITE;
  }
  if (!spoolBindsId(doc.as<JsonObjectConst>(), s_uid)) return STR_TTW_FAIL_SPOOL;
  s_check_binding = false;
  return 0;
}

// The tag on the reader selected for the page writes, and it is the parked one.
static bool selectParkedTag() {
  uint8_t uid[NFC_UID_MAX] = {0}, len = 0;
  if (!nfcReadPassiveTarget(uid, &len, SELECT_TIMEOUT_MS) || len != NTAG_UID_BYTES) return false;
  char got[sizeof(g_tag.uid_str)];
  snprintf(got, sizeof(got), "%02X:%02X:%02X:%02X:%02X:%02X:%02X",
           uid[0], uid[1], uid[2], uid[3], uid[4], uid[5], uid[6]);
  if (strcmp(got, s_uid) != 0) return false;
  ntagPagesSelect(uid, len);
  return true;
}

// What the tag holds now: it may have been written over since it was read.
enum TagNow { TAG_NOW_UNREAD, TAG_NOW_OTHER, TAG_NOW_TIGER_G };

static TagNow tagNow() {
  uint8_t p4[NTAG_BYTES_PER_PAGE], p9[NTAG_BYTES_PER_PAGE];
  if (!readPages(TIGER_FIRST_PAGE, 1, p4) || !readPages(TIGER_PAGE_MEASURE, 1, p9)) return TAG_NOW_UNREAD;
  const TigerKind k = tigerKindOf(p4);
  return (k == TIGER_V1 || k == TIGER_PLUS) && p9[UNIT_BYTE] == TIGER_UNIT_G ? TAG_NOW_TIGER_G
                                                                              : TAG_NOW_OTHER;
}

// One attempt. 0 when the tag holds the weight, ATTEMPT_RETRY, or why not.
static int attempt() {
  // Off the reader for one poll is a glitch as often as a lifted spool: tried
  // again like a failed read, reported as gone once the attempts run out.
  s_was_gone = !tag_present || strcmp(g_tag.uid_str, s_uid) != 0;
  if (s_was_gone) return ATTEMPT_RETRY;
  if (s_check_binding) {
    const int why = checkBinding();
    if (why) return why;
  }
  if (!selectParkedTag()) return ATTEMPT_RETRY;
  const TagNow now = tagNow();
  if (now == TAG_NOW_UNREAD) return ATTEMPT_RETRY;
  // Written over in the meantime: nothing left to do, and nothing went wrong.
  if (now == TAG_NOW_OTHER) {
    logSDf("Tiger: %s is no TigerTag in grams any more, nothing written", s_uid);
    return 0;
  }
  const uint32_t g = s_grams;   // clamped to 24 bits when parked
  const uint8_t page[NTAG_BYTES_PER_PAGE] = { (uint8_t)(g >> 16), (uint8_t)(g >> 8), (uint8_t)g, 0 };
  progressBegin(0);
  if (!wrPage(TIGER_PAGE_AVAILABLE, page) || !rdPageIs(TIGER_PAGE_AVAILABLE, page)) return ATTEMPT_RETRY;
  tagCacheMarkDirty();
  logSDf("Tiger: %s available %lu g written (spool %d)", s_uid, (unsigned long)g, s_spool);
  return 0;
}

int tagTigerWeightTick() {
  if (!s_pending || (int32_t)(millis() - s_next_ms) < 0) return 0;
  int why = attempt();
  if (why == ATTEMPT_RETRY && ++s_attempts < ATTEMPTS) {
    s_next_ms = millis() + ATTEMPT_GAP_MS;
    return 0;
  }
  if (why == ATTEMPT_RETRY) why = s_was_gone ? STR_OPTW_FAIL_GONE : STR_OPTW_FAIL_WRITE;
  if (why) logSDf("Tiger: weight not written to %s (%d), %u attempt(s)", s_uid, why,
                  (unsigned)s_attempts + 1);
  s_pending = false;
  return why;
}
