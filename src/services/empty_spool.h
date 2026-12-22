#pragma once

// The empty-spool offer (issue #120): the settings, and the decision that runs
// after the automatic weighing wrote a reading. Free of the UI; the popup and
// the settings rows live in src/ui and the web pages.

// Whether a spool that reads empty after weighing is offered for archiving.
// Loaded through the settings registry (id "empty_detect").
extern bool g_empty_spool_detect;

// The remaining weight at or below which the offer fires is g_empty_threshold_g
// (app/app_state.h, "empty_thresh"), the one threshold the move offer of #121
// reads too.

// Called after a weight is written, by the automatic weighing
// (autoWeightSettled()) and by a save from the weight popup. Decides whether
// the offer is due and, when it is, parks the reading and sets
// empty_spool_show_pending (app/deferred_actions.h).
void emptySpoolConsider(float gross_g);

// The offer's "No": remember the spool and its reading, so the same spool is
// not asked again until the weight moves (empty_spool_rules.h re-change gap).
void emptySpoolRefuse(int spool_id, float gross_g);

// The parked offer, read by the popup when it is built from the loop.
int   emptySpoolOfferSpoolId();
float emptySpoolOfferGrossG();
