#pragma once

#include <stdint.h>

// Spools & scale, and the lists one level below it (NFC tags, empty spools,
// setting up and checking the scale). One screen, scr_scale_sub, shows
// whichever list is current, so every screen opened from a row and closed
// again with buildScaleSubScreen() comes back to the list it was opened from.
void buildScaleSubScreen();

// Shows the list of a section (services/settings_registry.h): SEC_SCALE for
// the top, or one of the sections below it. From the loop only, through
// scale_page_pending: it deletes the screen the row that asked sits on.
void scaleMenuShowPage(uint8_t section);

// Spools & scale opened from the settings tile starts at the top, whatever
// list it showed when it was last left.
void scaleMenuResetToTop();

// Remembers where the list was scrolled to, for the rebuild that follows a
// toggle. Call it immediately before deleting the screen.
void scaleSubScrollRemember();

// Drops the remembered list without keeping its offset. For the paths that
// delete the screen and do not rebuild it - navigating away, not toggling.
void scaleSubScrollForget();
