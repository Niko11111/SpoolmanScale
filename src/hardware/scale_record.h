#pragma once

// A recording of a NAU7802 or HX711, for measuring how the scale's moving
// average should be built: every reading with its raw counts, whether it went
// into the average, and marks for what the tag and the questions did around
// it (a tag read, a missed read, a removal, a question shown). Started from
// the browser, it runs for a fixed time and is then fetched as one piece.
// A testing aid, maintenance only. While nothing records, every call here
// returns at once and the scale behaves exactly as without this file.
//
// The RS485 cell has its own step capture (scale_rs485_capture.h); this one
// is for the two ADCs read over the loop.

#include <stddef.h>
#include <stdint.h>

enum ScaleRecordState : uint8_t {
  SCALE_REC_IDLE,
  SCALE_REC_RUNNING,
  SCALE_REC_DONE,
};

// What happened at a mark. The value says more where one is given.
enum ScaleMark : uint8_t {
  SCALE_MARK_TAG_READ = 1,     // a poll found the tag; value: weight in mg
  SCALE_MARK_NFC_MISS,         // a poll missed a present tag; value: misses so far
  SCALE_MARK_TAG_KEPT_SILENT,  // silent tag held by the weight; value: weight in mg
  SCALE_MARK_TAG_REMOVED,      // removal declared; value: 1 by weight, 0 by grace period
  SCALE_MARK_TAG_KEPT_WEIGHT,  // removed, but the pad still carries it; value: mg
  SCALE_MARK_LOC_ASKED,        // location question requested
  SCALE_MARK_LOC_SHOWN,        // location picker built
  SCALE_MARK_AMS_SHOWN,        // AMS question shown
  SCALE_MARK_PICK_SHOWN,       // AMS bay picker shown
  SCALE_MARK_FILTER_RESET,     // the moving average was emptied
  SCALE_MARK_ZERO_SAVED,       // a new zero; value: the zero in counts
};

// Flag of a reading that also went into the moving average.
#define SCALE_REC_WINDOW 0x01

struct ScaleRecordSample {
  int32_t t_ms;     // since the start
  int32_t raw;      // ADC counts
  int32_t avg_mg;   // the moving average as it stood before this reading
  uint8_t flags;
};

struct ScaleRecordMark {
  int32_t t_ms;
  uint8_t code;
  int32_t value;
};

// duration_ms is capped at 60 s. every_conversion: also read the
// conversions the moving average skips; false records only what it takes.
// False when the buffer cannot be had in PSRAM. Starting again drops what
// was kept.
bool scaleRecordStart(uint32_t duration_ms, bool every_conversion);

// Ends a recording whose time is up. Every loop pass, from scale.cpp.
void scaleRecordTick();

bool scaleRecordRunning();
bool scaleRecordEveryConversion();
uint32_t scaleRecordDurationMs();
// The zero in counts when the recording started; later ones come as marks.
int32_t scaleRecordZeroAtStart();

// A reading of the ADC, from scale.cpp only. window: it goes into the average.
void scaleRecordSample(int32_t raw, bool window);

// The moving average took the reading recorded last after all: set its flag.
// Ignored unless that reading has this raw value.
void scaleRecordWindowLast(int32_t raw);

// Ignored unless a recording runs.
void scaleRecordMark(ScaleMark code, int32_t value);
// The same, with the weight on the pad in mg as the value.
void scaleRecordMarkWeight(ScaleMark code);

ScaleRecordState scaleRecordState();
const char *scaleRecordStateName();
size_t scaleRecordCount();
size_t scaleRecordMarkCount();
bool scaleRecordSampleAt(size_t i, ScaleRecordSample *out);
bool scaleRecordMarkAt(size_t i, ScaleRecordMark *out);
