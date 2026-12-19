#include "scale_filter.h"

#include <math.h>

void scaleFastReset(ScaleFastStrand &s) {
  s = ScaleFastStrand{};
}

static void windowRestart(ScaleFastStrand &s, float grams) {
  s.window[0] = grams;
  s.window_count = 1;
  s.window_next = 1 % SCALE_FAST_MAX_READINGS;
}

static void windowPush(ScaleFastStrand &s, float grams) {
  s.window[s.window_next] = grams;
  s.window_next = (s.window_next + 1) % SCALE_FAST_MAX_READINGS;
  if (s.window_count < SCALE_FAST_MAX_READINGS) s.window_count++;
}

static void recentPush(ScaleFastStrand &s, float grams) {
  s.recent[s.recent_next] = grams;
  s.recent_next = (s.recent_next + 1) % SCALE_SETTLED_READINGS;
  if (s.recent_count < SCALE_SETTLED_READINGS) s.recent_count++;
}

float scaleFastMean(const ScaleFastStrand &s) {
  if (s.window_count == 0) return 0.0f;
  float sum = 0.0f;
  for (int i = 0; i < s.window_count; i++) sum += s.window[i];
  return sum / s.window_count;
}

static void meanTake(ScaleFastStrand &s, float grams) {
  if (s.window_count == 0) {
    windowRestart(s, grams);
    return;
  }
  if (fabsf(grams - scaleFastMean(s)) <= SCALE_FAST_JUMP_G) {
    s.far_count = 0;
    windowPush(s, grams);
    return;
  }
  // Far from the mean: held back until confirmed, then the window starts at
  // the latest far reading. The earlier ones were on the way there.
  s.far_last = grams;
  if (++s.far_count >= SCALE_FAST_JUMP_CONFIRM) {
    s.far_count = 0;
    windowRestart(s, s.far_last);
  }
}

float scaleFastAdd(ScaleFastStrand &s, float grams) {
  const bool had_value = s.window_count > 0;
  recentPush(s, grams);
  meanTake(s, grams);
  const float mean = scaleFastMean(s);
  if (!had_value || !scaleFastSettled(s) || fabsf(mean - s.shown) >= SCALE_SHOWN_HOLD_G) {
    s.shown = mean;
  }
  return mean;
}

float scaleFastShown(const ScaleFastStrand &s) {
  return s.shown;
}

bool scaleFastHasValue(const ScaleFastStrand &s) {
  return s.window_count > 0;
}

bool scaleFastSettled(const ScaleFastStrand &s) {
  if (s.recent_count < SCALE_SETTLED_READINGS) return false;
  float lo = s.recent[0], hi = s.recent[0];
  for (int i = 1; i < SCALE_SETTLED_READINGS; i++) {
    lo = fminf(lo, s.recent[i]);
    hi = fmaxf(hi, s.recent[i]);
  }
  return hi - lo <= SCALE_SETTLED_SPREAD_G;
}
