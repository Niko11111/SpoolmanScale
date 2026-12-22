#include "empty_spool_popup.h"

#include <Arduino.h>
#include <lvgl.h>
#include <cstdio>
#include <cstring>

#include "app/app_loop.h"
#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "hardware/sd_logger.h"
#include "services/empty_spool.h"
#include "services/empty_spool_rules.h"
#include "services/backend_api.h"
#include "services/server_reach.h"
#include "services/spool_cache.h"
#include "services/spoolman_actions.h"
#include "services/tag_create_ntag.h"
#include "services/tag_write.h"
#include "services/tare_chain.h"
#include "buttons.h"
#include "info_popup.h"
#include "more_info_screen.h"
#include "lang.h"
#include "theme.h"
#include "ui_common.h"

// One question, three answers, in the look of the archive question
// (confirm_popup.cpp): 400 px box, the question in one line at 18 px, 56 px
// buttons with their captions at 18 px. The three stack, the likely answer on
// top and the way out at the bottom: archive and release, archive only, not now.
#define ES_BOX_W   400
#define ES_BTN_X    12
#define ES_BTN_W   (ES_BOX_W - 2 * ES_BTN_X)
#define ES_BTN_H    56
#define ES_BTN_GAP   8
#define ES_ICON_Y   12
#define ES_TITLE_Y  48
#define ES_SUB_Y    80
#define ES_BTN_Y0  104
#define ES_BOX_H   (ES_BTN_Y0 + 3 * ES_BTN_H + 2 * ES_BTN_GAP + ES_BTN_X)   // 300
#define ES_TEXT_PAD 40   // what the question stays clear of the box edge, both sides

static lv_obj_t *s_popup = nullptr;
// The offer the popup is about. Re-checked when an answer runs: a spool
// swapped while the question stood must not get the archive.
static int   s_spool_id = 0;
static float s_gross_g  = 0.0f;

bool isEmptySpoolPopupOpen() { return s_popup != nullptr; }

void emptySpoolClosePopups() {
  // The pointer is dropped now, so the popup counts as closed from this line;
  // the object itself is deleted on the next pass (releaseScreen()).
  if (s_popup) releaseScreen(&s_popup);
}

// Whether "release" would erase the tag on the reader now: the same test as
// the release question after the archive button (confirm_popup.cpp).
static bool emptySpoolEraseOnReader() {
  return tagIsWritableNtag() && tagCachedHasRecord() && !tagOnReaderIsMakers();
}

static void emptySpoolButtonY(int i, int *y) { *y = ES_BTN_Y0 + i * (ES_BTN_H + ES_BTN_GAP); }

// Parks the answer and closes the popup. Runs from the loop a pass later.
static void emptySpoolAnswer(uint8_t action) {
  empty_spool_action_pending   = action;
  empty_spool_action_spool_id  = s_spool_id;
  emptySpoolClosePopups();
}

// One of the three answers. Its look comes from its role (ui/buttons.h), so it
// reads like the same answer on every other screen; the way out keeps the
// leave look of every Cancel.
static lv_obj_t* emptySpoolAddButton(lv_obj_t *box, int i, const char *text,
                                     lv_event_cb_t cb) {
  int y;
  emptySpoolButtonY(i, &y);
  lv_obj_t *b = lv_btn_create(box);
  lv_obj_set_size(b, ES_BTN_W, ES_BTN_H);
  lv_obj_set_pos(b, ES_BTN_X, y);
  lv_obj_set_style_radius(b, UI_RADIUS_BTN, 0);
  if (text) {
    lv_obj_t *lbl = lv_label_create(b);
    lv_label_set_text(lbl, text);
    lv_obj_set_style_text_font(lbl, UI_FONT_TITLE, 0);
    lv_obj_center(lbl);
  }
  lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
  return b;
}

// The trash icon, the question and the reading it was computed from.
static void emptySpoolAddHeader(lv_obj_t *box, int title_id) {
  lv_obj_t *icon = lv_label_create(box);
  lv_label_set_text(icon, LV_SYMBOL_TRASH);
  lv_obj_set_style_text_color(icon, lv_color_hex(UI_COL_ARCHIVE_TEXT), 0);
  lv_obj_set_style_text_font(icon, UI_FONT_ICON, 0);
  lv_obj_align(icon, LV_ALIGN_TOP_MID, 0, ES_ICON_Y);

  lv_obj_t *title = lv_label_create(box);
  lv_label_set_text(title, T(title_id));
  lv_obj_set_style_text_color(title, lv_color_hex(UI_COL_INK), 0);
  lv_obj_set_style_text_font(title, UI_FONT_TITLE, 0);
  lv_obj_set_style_text_align(title, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(title, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(title, ES_BOX_W - ES_TEXT_PAD);
  lv_obj_align(title, LV_ALIGN_TOP_MID, 0, ES_TITLE_Y);

  // Releasing erases the tag on the reader when it carries our record; said
  // here, as the release question of the archive button says it.
  char sub[96];
  const float remaining = emptySpoolRemainingG(s_gross_g, sm_spool_weight, 0.0f);
  snprintf(sub, sizeof(sub), T(emptySpoolEraseOnReader() ? STR_EMPTY_SPOOL_SUB_ERASE
                                                         : STR_EMPTY_SPOOL_SUB), remaining);
  lv_obj_t *lbl_sub = lv_label_create(box);
  lv_label_set_text(lbl_sub, sub);
  lv_obj_set_style_text_color(lbl_sub, lv_color_hex(UI_COL_CAPTION), 0);
  lv_obj_set_style_text_font(lbl_sub, UI_FONT_CAPTION, 0);
  lv_obj_align(lbl_sub, LV_ALIGN_TOP_MID, 0, ES_SUB_Y);
}

// The three answers: archive and release, archive only, not now.
static void emptySpoolAddButtons(lv_obj_t *box) {
  // Archive and release the tag: the answer the offer is for. Green, as the
  // release after the archive button: the line under the question already
  // says when it erases the tag on the reader (Nikolai, 22.12.2026).
  // The broken chain in front, as on every button that releases a tag; the
  // trash of the archive is already the popup's own symbol.
  lv_obj_t *release = emptySpoolAddButton(box, 0, nullptr, [](lv_event_t *e) {
    logSDf("BTN: EmptySpool -> archive and release spool %d", s_spool_id);
    emptySpoolAnswer(EMPTY_SPOOL_ACT_RELEASE);
  });
  uiIconCaption(release, UI_SYMBOL_UNLINK, UI_FONT_ICON_OWN_TITLE, T(STR_EMPTY_SPOOL_YES),
                UI_FONT_TITLE);
  uiBtnRole(release, BTN_CONFIRM);
  // Archive, but keep the tag: the alternative that is neither go nor leave,
  // with the trash the weight popup's Archive button carries.
  char only[48];
  snprintf(only, sizeof(only), "%s  %s", LV_SYMBOL_TRASH, T(STR_EMPTY_SPOOL_ARCHIVE_ONLY));
  uiBtnRole(emptySpoolAddButton(box, 1, only, [](lv_event_t *e) {
              logSDf("BTN: EmptySpool -> archive only spool %d", s_spool_id);
              emptySpoolAnswer(EMPTY_SPOOL_ACT_ARCHIVE);
            }), BTN_NEUTRAL);
  // Not now: nothing changes, and the same spool is not asked again until it moves.
  styleLeaveButton(emptySpoolAddButton(box, 2, T(STR_EMPTY_SPOOL_NO), [](lv_event_t *e) {
    logSDf("BTN: EmptySpool -> not now, spool %d stays", s_spool_id);
    emptySpoolRefuse(s_spool_id, s_gross_g);
    emptySpoolClosePopups();
  }));
}

void emptySpoolShow(int spool_id, float gross_g) {
  // A stale offer: the spool left the pad while the flag waited a pass.
  if (!sm_found || sm_id != spool_id || sm_id <= 0 || sm_archived) {
    logSDf("Empty spool: offer for spool %d dropped, spool %d is loaded now", spool_id, sm_id);
    return;
  }
  emptySpoolClosePopups();
  s_spool_id = spool_id;
  s_gross_g  = gross_g;
  // A tare stored for this spool is a measurement; a filament or vendor
  // default is a catalog value, so the question words it as "looks empty".
  const int title_id = (sm_tare_source == TARE_SPOOL) ? STR_EMPTY_SPOOL_TITLE
                                                      : STR_EMPTY_SPOOL_TITLE_LOOKS;
  lv_obj_t *box = uiPopupBox(&s_popup, ES_BOX_W, ES_BOX_H);
  emptySpoolAddHeader(box, title_id);
  emptySpoolAddButtons(box);
}

// The answer's outcome where the screen would not show it: the popup has gone.
static void emptySpoolArchiveNote(int spool_id, bool ok) {
  char idbuf[12];
  snprintf(idbuf, sizeof(idbuf), "%d", spool_id);
  showInfoPopupArg(STR_WP_ARCHIVE, ok ? STR_ARCHIVE_LEFT_DONE : STR_ARCHIVE_LEFT_FAILED,
                   idbuf, ok ? INFO_DONE : INFO_WARN);
}

// The spool left the scale while the question stood, or another lies there
// now. The archive was still the answer, so it goes out by id, as for the
// spool a moved tag leaves behind; the tag is not released, since the one on
// the reader, if any, is not this spool's.
static void emptySpoolArchiveLeft(int spool_id) {
  if (!wifi_ok) {
    logSDf("Empty spool: answer for spool %d, no WiFi - not archived", spool_id);
    emptySpoolArchiveNote(spool_id, false);
    return;
  }
  const int code = serverReachNote(backendPatchArchiveSpool(cfg_spoolman_base, spool_id), true);
  const bool ok = backendWriteOk(code);
  logSDf("Empty spool: spool %d left the pad before the answer, archived by id HTTP %d, tag kept",
         spool_id, code);
  if (ok) spoolCacheForget("spool archived after leaving the pad");
  appLoopDropRemovalQuestions(spool_id);
  emptySpoolArchiveNote(spool_id, ok);
}

void emptySpoolHandleActions() {
  if (!empty_spool_action_pending) return;
  const uint8_t action = empty_spool_action_pending;
  empty_spool_action_pending = 0;
  const int spool_id = empty_spool_action_spool_id;
  if (!sm_found || sm_id != spool_id || sm_id <= 0) {
    emptySpoolArchiveLeft(spool_id);
    return;
  }
  // The archive first, as the offer said; the release only after it landed, so
  // a failed archive never leaves an active spool without its tag.
  if (!patchArchiveSpool()) {
    emptySpoolArchiveNote(spool_id, false);
    return;
  }
  appLoopDropRemovalQuestions(spool_id);
  if (action == EMPTY_SPOOL_ACT_RELEASE) {
    // The same steps as today's Archive -> Release, without the second
    // question: only when there is a binding or a tag to release. The erase
    // is agreed only for a tag the popup said it would erase; any other tag
    // on the reader gets the usual question afterwards.
    if (smBoundUidCount() == 0 && !tag_present) return;
    const bool erase = emptySpoolEraseOnReader();
    char erase_uid[26];
    snprintf(erase_uid, sizeof(erase_uid), "%s", erase ? tagCachedUid() : "");
    requestSpoolUnlink(spool_id, true, erase, erase_uid);
  }
}
