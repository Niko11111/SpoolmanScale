#include "app/backend_switch.h"

#include <Arduino.h>
#include <cstring>

// bambuddy_api.h and backend_api.h pull in ArduinoJson, which has to be parsed
// before lang.h defines T() - ArduinoJson uses T as a template parameter.
// Nothing here needs lang.h, so the plain includes are safe.
#include "services/backend_http.h"
#include "services/ams_presence.h"
#include "services/ams_source.h"
#include "services/backend_api.h"
#include "services/bambuddy_device.h"
#include "services/dried_batch.h"
#include "services/filaman_api.h"

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "app/label_server.h"
#include "app/label_pick.h"
#include "app/label_spool.h"
#include "hardware/sd_logger.h"
#include "services/ams_assign.h"
#include "services/ams_pick.h"
#include "services/location_state.h"
#include "services/server_refusal.h"
#include "services/remote_link.h"
#include "services/server_sets.h"
#include "services/spool_cache.h"
#include "services/tag_field.h"
#include "services/tag_pending.h"
#include "services/backend_profiles.h"
#include "services/server_name_rules.h"
#include "services/user_options.h"
#include "ui/header_status.h"
#include "ui/tag_display.h"
#include "web/web_server.h"

static volatile uint32_t s_generation = 0;

uint32_t backendGeneration() { return s_generation; }

void backendApplyHost(const char *host) {
  s_generation++;
  // A drying batch still running would carry on against the new address.
  driedBatchCancel();
  backendSetHost(host);
  backendConnClose();
  filamanForgetLocations();
  backendInvalidateExtraFieldCache();
  amsPresenceForget();
  serverRefusalForget();
  spoolCacheForget("host changed");
  labelSpoolForget();            // the label editor's spool is the old server's
  labelPickForget();             // so is the one picked in the browser
  labelServerForget();           // and so are its presets and preview
  tagPendingForget();            // its spool id is the old server's
  sm_reachable = false;          // unknown until the new address answers
}

bool backendApplyAmsSource(const char *host, const char *key) {
  if (!amsSourceSet(host, key)) return false;
  s_generation++;
  amsPresenceForget();
  return true;
}

// ---- while the old backend is still the current one --------------------
//
// Shared by a change of mode and a change of server set: both leave the
// servers the scale talked to until now.
static void leaveServer() {
  // An armed AMS window belongs to the server the scale is about to stop
  // talking to. Switching away would leave auto_assign_enabled set on it
  // until the next boot, because amsBootReconcile() runs once per boot behind
  // a function static and nothing else ever turns it off. Under "off" too:
  // the AMS button on a scale without a load cell arms it in every mode.
  if (backendIsFilaMan()) {
    amsWriteEnabled(false);
  }
  amsDropPending();
  // Same for the bay picker's note: the spool id in it belongs to the old
  // server, and the picker would otherwise open for it on the next removal.
  amsPickDropPending();
  // The cached answer belongs to the server being left behind.
  amsPresenceForget();

  // An open FilaMan link is a question the scale can no longer answer:
  // remoteLinkReport() bails out on the mode check and only writes a log
  // line, so the web dialog at the other end sits there until its own timeout.
  remoteLinkClear();
  remote_link_reject_pending = false;
}

// ---- caches and sessions that belong to the backend just left ----------
static void forgetServerCaches(const char *why) {
  // A refusal or a rate limit was about the old key or the old server.
  serverRefusalForget();

  // Keyed by nothing but a five minute TTL, so it would resolve and write ids
  // belonging to the other instance.
  filamanForgetLocations();

  // The extra field probe is keyed by base URL and invalidates itself, but the
  // text field list is not - it would still name the fields of the old server.
  backendInvalidateExtraFieldCache();

  // Keyed by address and backend as well, so it would notice on its own. Said
  // anyway: a spool id resolved against the wrong server is the most expensive
  // mistake there is here, and this gives the PSRAM back a loop pass later
  // instead of at the next link.
  spoolCacheForget(why);

  // A half written tag remembers a spool id, and finishing it would write that
  // id's spool from the new server onto it.
  tagPendingForget();

  // Resets the BamBuddy registration and asks the new server whether it keeps
  // its own database or proxies to Spoolman. That answer decides where every
  // read and write goes, and without this it would be up to half a minute
  // stale - during which the badge names the wrong one too. A no-op in the
  // other two modes.
  backendAfterConnect();
}

// ---- state on the panel ------------------------------------------------
static void clearPanelState() {
  sm_reachable = false;          // unknown until the new backend answers

  // The header abbreviation and the caption above the database weight name the
  // backend. Without this they would only catch up on the next reachability
  // change, which can be half a minute away, or on reboot.
  updateHeaderStatus();

  // Everything on screen came from the backend that was just left: spool id,
  // weights, drying date, and for an NTAG even the material and vendor, since
  // those live on the server rather than on the tag. None of it is true for
  // the new one, and the same spool may not exist there at all.
  //
  // This also clears both lookup markers, which is what makes the poll treat
  // the tag on the pad as new: it reads it again and asks the new backend
  // about it, without anyone having to lift the spool off.
  clearTagDisplay();
  // It hands the spool to the label editor on its way out; that one is the
  // old backend's too, and so are the presets and preview from its server.
  labelSpoolForget();
  labelPickForget();
  labelServerForget();

  // What clearTagDisplay() leaves behind. It is written for a spool being
  // taken off the pad, where these stay true for the 60 seconds the display
  // keeps the last reading - but across a backend change none of them is.
  sm_remaining = 0;
  sm_total = 0;
  sm_dup_count = 0;
  sm_archived = false;
  sm_location_id = 0;            // its name is cleared, the id was not
  sm_tag_conflict_spool = 0;
  sm_tag_conflict_filament = 0;
  sm_hw_uid_value[0] = '\0';     // belongs to a spool on the old server
  sm_vendor_g[0] = '\0';
  sm_tare_source = 0;

  // Spool ids are per backend, so the marker for "the location popup was
  // already shown for this spool" now points at a different spool.
  g_loc_popup_shown_for_id = -1;

  // The card_uids switch only means anything on a list field, and the
  // effective field depends on the backend: the native source applies on
  // Spoolman alone. Same clamp loadPrefs() does at boot.
  if (!tagFieldIsList()) g_card_uids_write = false;

  // Whether port 80 stays open depends on the mode: the FilaMan device
  // protocol holds it up on its own. Ask the one owner of the socket to settle
  // now rather than within the next second.
  webServerSyncState();
}

static void applySelection(BackendMode mode, uint8_t profile) {
  if (mode == backendMode() && profile == backendProfileId()) return;
  s_generation++;
  backendConnClose();   // open to the old backend's server
  // Before the mode changes under it: the rest of a drying batch would
  // otherwise be written through the other backend.
  driedBatchCancel();

  char from[SERVER_NAME_MAX + 1];
  snprintf(from, sizeof(from), "%s", backendName());
  leaveServer();
  backendSetSelection(mode, profile);
  logSDf("Backend: %s -> %s (full reset)", from, backendName());
  forgetServerCaches("backend changed");
  clearPanelState();
}

void backendApplyMode(BackendMode mode) { applySelection(mode, BP_SPOOLMAN); }

void backendApplyProfile(uint8_t profile) { applySelection(BACKEND_SPOOLMAN, profile); }

bool backendApplyAuth(uint8_t mode, const char *user, const char *secret) {
  const uint32_t before = spoolmanAccessStamp();
  if (!spoolmanSetAuth(mode, user, secret)) return false;
  // Only requests in Spoolman mode carry this access (spoolman_api.cpp): under
  // another backend the server the scale talks to has not changed.
  if (backendMode() == BACKEND_SPOOLMAN && spoolmanAccessStamp() != before) {
    s_generation++;
    server_access_change_pending = true;
  }
  return true;
}

void backendApplyAccessChange() {
  logSD("Backend: access changed, what the old access read is let go");
  driedBatchCancel();
  leaveServer();
  forgetServerCaches("access changed");
  clearPanelState();
}

bool backendApplySetSwap() {
  s_generation++;
  backendConnClose();   // open to a server of the set being parked
  driedBatchCancel();
  leaveServer();
  const bool ok = serverSetsSwap();
  forgetServerCaches("server set changed");
  clearPanelState();
  return ok;
}
