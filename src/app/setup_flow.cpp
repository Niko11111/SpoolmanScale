#include "setup_flow.h"

#include <Arduino.h>
#include <cstring>

#include "app_config.h"
#include "app/app_state.h"
#include "hardware/sd_logger.h"
#include "services/backend.h"
#include "services/backend_profiles.h"
#include "services/prefs_store.h"
#include "services/user_options.h"
#include "ui/theme.h"

void setSetupActive(bool active, const char *reason) {
  if (setup_active == active) return;
  setup_active = active;
  logSDf("SETUP: %s (%s)", active ? "active" : "ended", reason ? reason : "?");
  Serial.printf("SETUP: %s (%s)\n", active ? "active" : "ended", reason ? reason : "?");
  // Finished, skipped or closed: neither a first setup nor anything to resume.
  if (!active) setupForgetFresh();
  if (!active && cfg_setup_resume) {
    cfg_setup_resume = false;
    prefsPutBool("setup_resume", false);
  }
}

void logSetupBootState(const char *branch) {
  // Everything needed to tell a real first boot from menu navigation, in one
  // line: which firmware is actually running, which branch the boot logic
  // took, and the values that branch depends on.
  logSDf("BOOT: %s branch=%s lang_set=%d first_boot=%d ssid=%s setup_resume=%d setup=%d",
         FW_VERSION, branch,
         cfg_lang_set ? 1 : 0,
         cfg_first_boot ? 1 : 0,
         strlen(cfg_wifi_ssid) > 0 ? "set" : "empty",
         cfg_setup_resume ? 1 : 0,
         setup_active ? 1 : 0);
  Serial.printf("BOOT: %s branch=%s lang_set=%d first_boot=%d ssid=%s setup_resume=%d setup=%d\n",
         FW_VERSION, branch,
         cfg_lang_set ? 1 : 0,
         cfg_first_boot ? 1 : 0,
         strlen(cfg_wifi_ssid) > 0 ? "set" : "empty",
         cfg_setup_resume ? 1 : 0,
         setup_active ? 1 : 0);
}

// A backend whose credentials are entered in the browser has that step on
// top of WiFi, backend, server and scale.
static bool setupHasCredentialStep() {
  return backendAuthInBrowser();
}

// A partner's tile leads straight on to its key: its address is built in, so
// neither the server step nor the online page comes in between.
static bool setupHasAddressStep() {
  return !(backendProfileIsOnline() && backendProfileIsPartner(backendProfileId()));
}

#define SETUP_FIXED_STEPS 2   // WiFi, backend

// Without a load cell the scale step is never shown, so it is not counted.
int setupStepCount() {
  return SETUP_FIXED_STEPS + (setupHasAddressStep() ? 1 : 0) + (setupHasCredentialStep() ? 1 : 0)
       + (g_scale_fitted ? 1 : 0);
}

// The online page, then the key of the service picked there.
int setupStepTotal(SetupStep step) {
  if (step != SETUP_STEP_ONLINE) return setupStepCount();
  return SETUP_FIXED_STEPS + 2 + (g_scale_fitted ? 1 : 0);
}

int setupStepNumber(SetupStep step) {
  switch (step) {
    case SETUP_STEP_WIFI:        return 1;
    case SETUP_STEP_BACKEND:     return 2;
    case SETUP_STEP_SERVER:      return 3;
    case SETUP_STEP_ONLINE:      return 3;
    case SETUP_STEP_CREDENTIALS:
      if (!setupHasCredentialStep()) return 0;
      return setupHasAddressStep() ? 4 : 3;
    case SETUP_STEP_SCALE:       return setupStepCount();
    default:                     return 0;
  }
}

SetupStep setupStepAfterBackend() {
  if (!backendProfileIsOnline()) return SETUP_STEP_SERVER;
  return setupHasAddressStep() ? SETUP_STEP_ONLINE : SETUP_STEP_CREDENTIALS;
}

static bool s_server_later = false;
static bool s_key_required = false;

void setupNoteServerLater(bool later)    { s_server_later = later; }
bool setupServerLater()                   { return s_server_later; }
void setupNoteKeyRequired(bool required) { s_key_required = required; }
bool setupKeyRequired()                   { return s_key_required; }

// In flash, not in RAM: first_boot goes off at the same Start, so a power cut
// before the WiFi is stored brings the setup back through the WiFi branch,
// and it is still the first one.
#define PREF_SETUP_FRESH "setup_fresh"   // bool, only while a first setup runs

void setupNoteFresh() { prefsPutBool(PREF_SETUP_FRESH, true); }

void setupForgetFresh() {
  if (prefsHasKey(PREF_SETUP_FRESH)) prefsRemoveKey(PREF_SETUP_FRESH);
}

// Only once per setup, and never over a choice stored before: in the browser
// while the setup ran, or on a scale set up earlier.
static bool setupAdoptsFollow() {
  return prefsGetBool(PREF_SETUP_FRESH, false) && !uiThemeFollowChosen();
}

const char *setupColoursFrom() {
  if (!setupAdoptsFollow()) return nullptr;
  const UiThemeId next = uiThemeResolve(uiThemeStored(), true);
  if (next == uiThemeActive()) return nullptr;
  return uiThemeFamilyName(next);
}

void setupFinishColours() {
  if (!setupAdoptsFollow()) return;
  const char *from = setupColoursFrom();
  if (!uiThemeFollowStore(true)) {
    logSD("Theme: storing follow-the-backend at the end of the setup failed, colours stay");
    return;
  }
  if (!from) return;
  // first_boot went off at the welcome screen's Start; ending the setup here
  // clears setup_resume and setup_fresh, so the restart boots into the normal
  // branch and nothing is adopted twice.
  setSetupActive(false, "finished, restart for the backend's colours");
  logSDf("Theme: the first setup takes the colours of %s, restarting", from);
  prefsFlush();
  ESP.restart();
}
