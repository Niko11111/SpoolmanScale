#pragma once
// The fast weight strand for the display: the mean of the readings since the
// last jump, and whether the pad stands still. Pure logic, no Arduino, so
// test/test_scale_filter.py compiles it on the host.
//
// The calm strand (scale_weight_g, app_loop.cpp) stays the moving average of
// today and feeds every rule. This one only shows: a spool put down reaches
// its final value in 0.2 to 0.7 s instead of 1.3 to 2.5 s, and lying still it
// scatters 0.1 g peak to peak like the calm one (measured on a NAU7802,
// 19.12.2026, Notes/SpoolmanScale_Gewicht_Regeln_Plan_v1_0.md section 11).
//
// Values are grams of a calibrated cell. An uncalibrated cell reads counts,
// where every reading would be a jump: the caller shows the calm strand then.

// At most this many readings in the mean: about 1.7 s at the 9.2 readings a
// second a NAU7802 delivers, so lying still it averages twice what the calm
// strand does.
constexpr int SCALE_FAST_MAX_READINGS = 16;
// A reading this far from the mean is a candidate for a jump. A NAU7802
// scatters 0.05 g (one sigma), a touch of the table a few grams.
constexpr float SCALE_FAST_JUMP_G = 3.0f;
// This many far readings in a row make the jump: one spike alone does not
// move the display, and a value in the middle of a landing is replaced by
// the next one instead of being held.
constexpr int SCALE_FAST_JUMP_CONFIRM = 2;
// "Settled": the last readings, counted in readings and not in time (the loop
// can stall for 1.9 s while a Bambu tag is read, with no reading at all),
// span no more than this.
constexpr int SCALE_SETTLED_READINGS = 5;
constexpr float SCALE_SETTLED_SPREAD_G = 1.0f;
// While the pad is settled, the value shown moves only once the mean has
// moved this far from it. Without it the last digit at 0.1 g resolution
// flickered whenever the mean sat between two tenths (Nikolai, 19.12.2026).
// A jump, a spool put down or lifted, unsettles the pad and is shown at once.
constexpr float SCALE_SHOWN_HOLD_G = 0.1f;

struct ScaleFastStrand {
  float window[SCALE_FAST_MAX_READINGS];
  int window_count;
  int window_next;
  float far_last;   // the latest far reading, the start of a confirmed jump
  int far_count;
  float recent[SCALE_SETTLED_READINGS];
  int recent_count;
  int recent_next;
  float shown;      // the value for the display and the snapshots
};

void scaleFastReset(ScaleFastStrand &s);
// Takes one reading, returns the mean shown from now on.
float scaleFastAdd(ScaleFastStrand &s, float grams);
float scaleFastMean(const ScaleFastStrand &s);
// The mean, held while the pad is settled and the mean stays within
// SCALE_SHOWN_HOLD_G of it.
float scaleFastShown(const ScaleFastStrand &s);
bool scaleFastHasValue(const ScaleFastStrand &s);
bool scaleFastSettled(const ScaleFastStrand &s);
