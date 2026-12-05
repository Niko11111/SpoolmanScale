#pragma once

#include <lvgl.h>

// ============================================================
//  AN EMPTY SPOOL TAKEN OFF BY HAND
//
//  For a spool that has no tag and no entry: hold Tare, pick the empty spool
//  from the same lists a new spool gets (spool_options_popup.h) or type its
//  weight, and the main screen's weight leaves it out (g_spool_offset_g)
//  while no spool with an empty weight of its own is loaded. The pad reads
//  minus that weight while it is empty. Nothing sent to a backend uses it.
//  While an offset is set, the first tap on Tare only removes it and keeps
//  the zero from before; the next tap zeroes as always. The button shows the
//  offset under its word TARE.
// ============================================================

// Adds the hold and the mark to the Tare button. Without a load cell there is
// no button, and nothing happens.
void tareOffsetAttach(lv_obj_t* tare_button);
// True once for the click LVGL sends when a hold is let go: Tare's own
// handler returns on it instead of taring.
bool tareOffsetTookClick();
// For a tap on Tare: removes a set offset and returns true, so the tap does
// not zero the pad with whatever lies on it. False when there is none.
bool tareOffsetClearByTap();
// From the loop: the mark follows the offset, which a tare anywhere may clear.
void tareOffsetTick();
