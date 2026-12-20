#pragma once

// ============================================================
//  A SPOOL LIFTED FROM THE SCALE, FOR FLOWS WITHOUT A TAG
//
//  "Spool by ID" and the New / Copy flow started from it have no tag whose
//  loss would say the spool is gone, so the scale tells: a load of at least
//  ID_SPOOL_LOAD_MIN_G that falls back under it and stays away for the hold
//  time (Settings > Spools & scale; 1 s for a hold time of 0 s). A spool put
//  back in time cancels it. A flow opened over an empty scale never lifts
//  anything: the spool has to have been on the pad while the flow was open.
// ============================================================

struct ScaleLiftWatch {
  float         peak_g     = 0.0f;   // the most the pad carried while watched
  unsigned long lifted_ms  = 0;      // when it dropped below the load, 0 while on
};

// Call every loop pass. `watching` is false while the flow is closed: the
// state is dropped then. True once, when the lift has lasted long enough.
bool scaleLiftWatchTick(ScaleLiftWatch& w, bool watching);
