#pragma once

#include <stdint.h>

// The device web server serves both the firmware upload and the FilaMan
// credential form, so one screen covers all of it. Only the framing differs:
// what the title says, where "back" goes, and whether the credential status
// is shown.
enum WebScreenContext : uint8_t {
  WEB_CTX_FIRMWARE = 0,   // opened from the update page, back to it
  WEB_CTX_BACKEND  = 1,   // opened from the backend menu, back to that menu
  WEB_CTX_SETUP    = 2,   // credential step of the first time setup
  WEB_CTX_DRYING   = 3,   // drying thresholds, back to the reminder screen
  WEB_CTX_ADDRESS  = 4,   // the server address screen, for what its pad cannot type
};

void showOtaBrowserScreen(WebScreenContext ctx = WEB_CTX_FIRMWARE);
// The backend context with a partner's key cards, before the switch to it:
// the active backend stays until the browser connects the partner.
void showPartnerKeyScreen(uint8_t id);
void buildOtaBrowserScreen();

// Closes again what showing the screen had to switch on. Called by every path
// that hides or deletes it; does nothing when the visit opened nothing.
void otaBrowserEndVisit();

// True while the setup's credentials step stands on the display. The web page
// asks it before telling the browser to go on at the scale.
bool otaBrowserSetupStepShown();

// The partner whose key cards stand on the display before the switch, for the
// web page to open its card; BP_COUNT when there is none.
uint8_t otaBrowserKeyProfile();

// The browser switched the backend while the setup's browser screen stood on
// the display (credentials or address step): that step belonged to the old
// one. Moves the scale to the step that fits the new one. Outside the setup,
// a partner connected from its key cards returns to the backend page. Loop only.
void otaBrowserFollowBackendSwitch();

// The firmware row after an upload or a GitHub install asked from the browser
// failed: the status in red, what to do under it. Does nothing off screen.
void otaBrowserShowUploadFailed();

// Keeps the two credential rows current while the user types in the browser.
// Cheap: it only reads values already held in memory, no request. Does
// nothing unless the screen is visible in a credential context.
void refreshWebCredentialRows();
