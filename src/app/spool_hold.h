#pragma once

#include <stdint.h>

// ============================================================
//  HOW LONG A LIFTED SPOOL STAYS ON THE MAIN SCREEN
//
//  A spool whose tag was lifted from the reader, or one shown by its id and
//  taken off the pad, stays on screen for a while: long enough to tap the
//  location or AMS button on the way, or to put it back. This was a fixed
//  minute for tags (the former NO_TAG_CLEAR_MS in app_loop.cpp) and 15 s for
//  an id (the former ID_SPOOL_LIFTED_MS). Both follow one setting now,
//  Settings > Display > Layout, kept in NVS under SPOOL_HOLD_PREF_KEY.
// ============================================================

#define SPOOL_HOLD_PREF_KEY      "spool_hold_s"   // NVS key (max. 15 characters)
#define SPOOL_HOLD_DEFAULT_S     60

// The range of the slider on the Layout tab, in seconds, in steps of one. A
// stored value outside it (an older build allowed more) is clamped to it.
#define SPOOL_HOLD_MIN_S         0   // 0 = back to "no spool" at once
#define SPOOL_HOLD_MAX_S         60

uint16_t spoolHoldSeconds();
void     setSpoolHoldSeconds(uint16_t seconds);
// 0 when the hold time is 0 s: the spool is dropped at once, no return card.
unsigned long spoolHoldTimeoutMs();

// > 0 while a spool stays shown after its lift, the milliseconds left (at
// least 1 until the display is really cleared); 0 otherwise. Covers a tag
// (tagLiftedRemainingMs() in app_loop.cpp) and a spool by id
// (idSpoolLiftedRemainingMs() in app/id_spool.cpp).
unsigned long spoolLiftedRemainingMs();

// A tap on the "back to home" card: ends the wait at once. Only parked here;
// appLoop() collects it on its next pass.
void spoolLiftedEndNow();
bool spoolLiftedEndTaken();
