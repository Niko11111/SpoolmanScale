#pragma once

#include <stdint.h>

// System > Firmware update: the update page, which looks for an update on
// opening (check_now). Coming back from the browser upload it does not.
// Without an argument (the simulator's "open ghota") it does not look.
void showOtaGithubScreen(bool check_now = false);
// The background check finished (services/update_check.cpp, loop task):
// answered is false for a failure or a release too large for the slot. Shown
// only while the page waits for it.
void otaGithubBackgroundDone(bool answered);
// Once per loop pass: a wait for the background check that got no answer
// gives the page back its tap.
void otaGithubTick();
// The button's parked check was dropped (app/app_loop.cpp): the page leaves
// "checking" for its opening state.
void otaGithubCheckGaveUp();
void buildOtaGithubScreen();
// The screen is deleted from several navigation paths that know nothing of
// the labels on it, while the parked check and the downgrade path write them
// from the loop up to ten seconds later. Called wherever the screen goes.
void otaGithubForgetLabels();
void doGithubOtaCheck();
void doGithubOtaFlash(const char* version);

// The full-screen cover shown while an image is written: icon, bar, byte
// counter, and the line asking not to cut the power.
//
// Public because an install asked for from the web UI writes the same flash
// and has to say so on the device. Without it the scale sits on its normal
// screen, responsive, for the minute the download takes - and it stays
// responsive, because githubFlashTag() pumps lv_timer_handler() from inside
// its own read loop.
//
// Show() is idempotent. Hide() belongs on every path that does not restart.
void otaGithubOverlayShow();
void otaGithubOverlayProgress(uint32_t done, uint32_t total);
void otaGithubOverlayHide();

// True while the user is looking at the GitHub OTA screen. The background
// check uses this to leave a manual result on screen alone.
bool otaGithubScreenVisible();
