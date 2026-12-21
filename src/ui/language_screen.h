#pragma once

void showLanguageScreen();

// Deletes the screen if it is up. Used by the time zone screen, which takes
// its place rather than covering it.
void closeLanguageScreen();
// After the browser changed the zone: the zone's row shows the new one. The
// screen is not rebuilt, which would drop a language or date format picked
// and not yet confirmed.
void languageScreenZoneChanged();
// For hideAllOverlays(); showMainScreen() closes it.
void hideLanguageScreen();
