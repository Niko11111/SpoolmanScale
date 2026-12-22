#pragma once

#include <stdint.h>

#include "services/drift_rules.h"

// ============================================================
//  DRIFT WATCH - the auto-tare corrections, kept and judged
// ============================================================
//
// Auto-tare quietly corrects the zero while the pad is empty. Every correction
// is appended here as a DriftRec (day, amount, room temperature) and kept in a
// ring in the data partition, so the view survives a power cut. The verdict -
// whether the zero drifts more than usual - is the pure logic in
// drift_rules.h, run over a small in-RAM mirror of the recent records, so the
// loop never has to re-read flash just to judge.
//
// Nothing here talks to LVGL or the network. It writes one 8 kB region of the
// data partition (services/data_layout.h) and is read by the diagnosis banner
// and the web page. Every write is a few bytes; appends happen a handful of
// times a day, so wear is not a concern.

// How many of the newest records the in-RAM mirror keeps for the verdict and
// the web page. A few corrections a day is months of history; a noisy cell
// fills it with recent days, which is exactly what the verdict then reports.
#define DRIFT_RAM_MAX 128

// Whether a drift hint raises the diagnosis banner on the scale. Off until
// records from real scales show where the thresholds belong: cheap cells
// follow the room temperature, and a banner without a fault would only worry
// people (decided 22.12.2026). Until then the verdict shows on the status page
// in the browser and each change of it is logged.
#define DRIFT_BANNER_ON 0

// Loads the mirror from the data partition. Called once at boot; safe to call
// again. Logs the ring's state once.
void driftWatchBegin();

// Appends one correction, in grams, taken from scaleAutoTareTick(). Reads the
// room temperature itself (climateStoreSmoothed) and the calendar day. A
// correction without a clock is not kept at all, as its day is unknown; one
// without a data partition is mirrored in RAM for this session only. Idempotent while the sensor is absent.
void driftWatchRecord(float amount_g);

// Whether the zero drifts more than usual. False while auto-tare is off - the
// hint belongs to a correction mechanism the owner has switched on - and while
// there are too few records to judge. Cheap: the mirror, not the flash.
bool driftWatchHint();

// The in-RAM mirror, oldest first, and its count. Read-only, for the web page;
// the same task that serves the page also writes the mirror, so it cannot be
// torn. Valid after driftWatchBegin().
const DriftRec *driftWatchMirror(uint16_t *count);
