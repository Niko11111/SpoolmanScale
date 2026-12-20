#include "app/spool_hold.h"

#include "app/app_loop.h"
#include "app/id_spool.h"
#include "services/prefs_store.h"

static int           s_seconds  = -1;      // -1 = not read from NVS yet
static volatile bool s_end_now  = false;

static uint16_t clampSeconds(int s) {
  if (s < SPOOL_HOLD_MIN_S) return SPOOL_HOLD_MIN_S;
  if (s > SPOOL_HOLD_MAX_S) return SPOOL_HOLD_MAX_S;
  return (uint16_t)s;
}

uint16_t spoolHoldSeconds() {
  if (s_seconds < 0) s_seconds = clampSeconds(prefsGetInt(SPOOL_HOLD_PREF_KEY, SPOOL_HOLD_DEFAULT_S));
  return (uint16_t)s_seconds;
}

void setSpoolHoldSeconds(uint16_t seconds) {
  s_seconds = clampSeconds(seconds);
  prefsPutInt(SPOOL_HOLD_PREF_KEY, s_seconds);
}

unsigned long spoolHoldTimeoutMs() {
  return (unsigned long)spoolHoldSeconds() * 1000UL;
}

unsigned long spoolLiftedRemainingMs() {
  const unsigned long id_left = idSpoolLiftedRemainingMs();
  return id_left ? id_left : tagLiftedRemainingMs();
}

void spoolLiftedEndNow() {
  if (spoolLiftedRemainingMs() > 0) s_end_now = true;
}

bool spoolLiftedEndTaken() {
  const bool taken = s_end_now;
  s_end_now = false;
  return taken;
}
