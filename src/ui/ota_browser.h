#pragma once

#include <stdint.h>

// The device web server serves both the firmware upload and the FilaMan
// credential form, so one screen covers all of it. Only the framing differs:
// what the title says, where "back" goes, and whether the credential status
// is shown.
enum WebScreenContext : uint8_t {
  WEB_CTX_FIRMWARE = 0,   // opened from the update menu
  WEB_CTX_BACKEND  = 1,   // opened from the backend menu, back to that menu
  WEB_CTX_SETUP    = 2,   // credential step of the first time setup
  WEB_CTX_DRYING   = 3,   // drying thresholds, back to the reminder screen
  WEB_CTX_ADDRESS  = 4,   // the server address screen, for what its pad cannot type
};

void showOtaBrowserScreen(WebScreenContext ctx = WEB_CTX_FIRMWARE);
void buildOtaBrowserScreen();

// Closes again what showing the screen had to switch on. Called by every path
// that hides or deletes it; does nothing when the visit opened nothing.
void otaBrowserEndVisit();

// True while the setup's credentials step stands on the display. The web page
// asks it before telling the browser to go on at the scale.
bool otaBrowserSetupStepShown();

// The browser switched the backend while the setup's credentials step stood on
// the display: that step belonged to the old one. Moves the scale on to the
// step that follows the backend choice for the new one. Loop only.
void otaBrowserFollowBackendSwitch();

// The firmware row after an upload or a GitHub install asked from the browser
// failed: the status in red, what to do under it. Does nothing off screen.
void otaBrowserShowUploadFailed();

// Keeps the two credential rows current while the user types in the browser.
// Cheap: it only reads values already held in memory, no request. Does
// nothing unless the screen is visible in a credential context.
void refreshWebCredentialRows();
