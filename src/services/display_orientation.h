#pragma once

// Whether the picture is turned by 180 degrees, for a scale mounted the other
// way up. The one place that reads and writes the setting; the switch for it
// is in the browser only (Settings > Display/Sound).
//
// Read once by loadPrefs(), before the panel starts, so the first frame is
// already the right way up.
void displayOrientationLoad();

// Turns the panel at once and stores the choice. False when the NVS write
// failed: the picture is turned all the same, and the choice lasts until the
// next restart. Loop task only, outside every LVGL callback - the browser's switch
// park the request (display_flip_pending) and the loop carries it out.
bool displayOrientationSet(bool flipped);
