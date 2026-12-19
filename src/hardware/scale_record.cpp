#include "scale_record.h"

#include <Arduino.h>
#include <esp_heap_caps.h>
#include <math.h>

#include "app/app_state.h"
#include "sd_logger.h"

// 2000 readings cover 60 s at 10 SPS with room for an HX711 strapped to more,
// 512 marks a tag polled twice a second for a minute with all its misses.
// 37 kB in PSRAM: a testing aid must not take internal RAM from LVGL and the
// workers.
static constexpr size_t   REC_SAMPLES_MAX = 2000;
static constexpr size_t   REC_MARKS_MAX = 512;
static constexpr uint32_t REC_MS_MAX = 60000;
static constexpr float    MG_PER_G = 1000.0f;

struct RecSample {
  uint32_t at_ms;
  int32_t  raw;
  int32_t  avg_mg;
  uint8_t  flags;
};

struct RecMark {
  uint32_t at_ms;
  int32_t  value;
  uint8_t  code;
};

static RecSample       *s_samples = nullptr;
static RecMark         *s_marks = nullptr;
static ScaleRecordState s_state = SCALE_REC_IDLE;
static size_t           s_count = 0;
static size_t           s_mark_count = 0;
static uint32_t         s_start_ms = 0;
static uint32_t         s_duration_ms = 0;
static bool             s_every = false;
static int32_t          s_zero_at_start = 0;

static bool haveBuffers() {
  if (!s_samples) {
    s_samples = (RecSample *)heap_caps_malloc(REC_SAMPLES_MAX * sizeof(RecSample),
                                              MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }
  if (!s_marks) {
    s_marks = (RecMark *)heap_caps_malloc(REC_MARKS_MAX * sizeof(RecMark),
                                          MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }
  return s_samples && s_marks;
}

bool scaleRecordStart(uint32_t duration_ms, bool every_conversion) {
  if (!haveBuffers()) {
    logSD("Scale recording: no PSRAM for the buffer");
    return false;
  }
  s_count = 0;
  s_mark_count = 0;
  s_duration_ms = duration_ms < REC_MS_MAX ? duration_ms : REC_MS_MAX;
  s_every = every_conversion;
  s_zero_at_start = zero_offset;
  s_start_ms = millis();
  s_state = SCALE_REC_RUNNING;
  logSDf("Scale recording started: %lu ms, %s", (unsigned long)s_duration_ms,
         s_every ? "every conversion" : "the average's readings only");
  return true;
}

static void finish(const char *why) {
  s_state = SCALE_REC_DONE;
  logSDf("Scale recording done (%s): %u readings, %u marks over %lu ms", why, (unsigned)s_count,
         (unsigned)s_mark_count, (unsigned long)(millis() - s_start_ms));
}

void scaleRecordTick() {
  if (s_state == SCALE_REC_RUNNING && millis() - s_start_ms >= s_duration_ms) finish("time up");
}

bool scaleRecordRunning() { return s_state == SCALE_REC_RUNNING; }
bool scaleRecordEveryConversion() { return s_every; }
uint32_t scaleRecordDurationMs() { return s_duration_ms; }
int32_t scaleRecordZeroAtStart() { return s_zero_at_start; }

void scaleRecordSample(int32_t raw, bool window) {
  if (s_state != SCALE_REC_RUNNING) return;
  const RecSample smp = { (uint32_t)millis(), raw, (int32_t)lroundf(scale_weight_g * MG_PER_G),
                          (uint8_t)(window ? SCALE_REC_WINDOW : 0) };
  s_samples[s_count++] = smp;
  if (s_count == REC_SAMPLES_MAX) finish("buffer full");
}

void scaleRecordWindowLast(int32_t raw) {
  if (s_state != SCALE_REC_RUNNING || s_count == 0) return;
  if (s_samples[s_count - 1].raw == raw) s_samples[s_count - 1].flags |= SCALE_REC_WINDOW;
}

void scaleRecordMark(ScaleMark code, int32_t value) {
  if (s_state != SCALE_REC_RUNNING || s_mark_count == REC_MARKS_MAX) return;
  s_marks[s_mark_count++] = { (uint32_t)millis(), value, (uint8_t)code };
}

void scaleRecordMarkWeight(ScaleMark code) {
  scaleRecordMark(code, (int32_t)lroundf(scale_weight_g * MG_PER_G));
}

ScaleRecordState scaleRecordState() { return s_state; }

const char *scaleRecordStateName() {
  switch (s_state) {
    case SCALE_REC_RUNNING: return "running";
    case SCALE_REC_DONE:    return "done";
    default:                return "idle";
  }
}

// Read out only once the recording has ended: while it runs, the buffer is
// still being written from the loop.
size_t scaleRecordCount() { return s_state == SCALE_REC_DONE ? s_count : 0; }
size_t scaleRecordMarkCount() { return s_state == SCALE_REC_DONE ? s_mark_count : 0; }

bool scaleRecordSampleAt(size_t i, ScaleRecordSample *out) {
  if (i >= scaleRecordCount()) return false;
  const RecSample &s = s_samples[i];
  *out = { (int32_t)(s.at_ms - s_start_ms), s.raw, s.avg_mg, s.flags };
  return true;
}

bool scaleRecordMarkAt(size_t i, ScaleRecordMark *out) {
  if (i >= scaleRecordMarkCount()) return false;
  const RecMark &m = s_marks[i];
  *out = { (int32_t)(m.at_ms - s_start_ms), m.code, m.value };
  return true;
}
