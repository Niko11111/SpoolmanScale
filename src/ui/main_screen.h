#pragma once

struct TagInfo;   // services/tag_write.h

void buildUI();
void updateDisplay();

// Fills material, brand, colour and temperature from the tag itself, for the
// stretch between putting a spool down and the backend answering. Everything
// the record does not carry is left alone.
//
// g_tag is deliberately not touched: half the code tells a Bambu tag from an
// NTAG by g_tag.material being filled - see querySpoolman() - and an NTAG that
// showed up there would be treated as a Bambu tag everywhere from the link
// filter to the spool the scale offers to create.
void showTagInfoOnDisplay(const TagInfo *ti);

// ---- Main screen layout: "Slim" (two cards) or "Detail" (original) ----
// Chosen in Settings > Display > Layout, kept in NVS under this key
// (max. 15 characters for an NVS key). Default: Slim.
#define MAIN_LAYOUT_PREF_KEY "ui_slim"

// true = Slim, false = Detail. Read from NVS on first use.
bool mainScreenSlim();

// Stores the choice in NVS and switches the main screen at once.
void setMainScreenSlim(bool slim);

// Shows the layout mainScreenSlim() names. Called by buildUI() and
// setMainScreenSlim(); safe to call before buildUI() (does nothing then).
void applyMainScreenMode();

// Slim State 1 shows an "Update" shortcut while an update is waiting. Called by
// showUpdateBadges() so a finished check shows or hides it at once; the state
// changes are handled by the two-card refresh itself.
void mainScreenUpdateShortcut(bool update_waiting);

// Slim State 3: a weight was saved to the backend (manual Save, or
// Auto-Weight). The right card's bottom strip shows a green tick and "Saved"
// for 1.5 s, then goes back to its normal text; leaving State 3 clears it.
void mainScreenWeightSaved();

// ---- Clock in the top centre of the Slim main screen ----
// Settings > Display > Layout > "Show clock". NVS key (max. 15 characters),
// default ON. The clock shows HH:MM of the local time and stays hidden while
// the system clock is not set yet (before NTP / HTTP Date), in Detail mode
// and while a status pill from the top-left would run into it.
#define SHOW_CLOCK_PREF_KEY "show_clock"

bool mainScreenClockEnabled();

// Stores the choice in NVS and shows or hides the clock at once.
void setMainScreenClockEnabled(bool on);
