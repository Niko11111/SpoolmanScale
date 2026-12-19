#include "web/pages/page_scale_record.h"

#include <Arduino.h>
#include <stdlib.h>
#include <string.h>

#include "app/app_state.h"
#include "app_config.h"
#include "hardware/scale.h"
#include "hardware/scale_record.h"
#include "web/web_access.h"

#include "lang.h"

// A minute unless the request says otherwise, every conversion unless all=0.
static constexpr long   RECORD_MS_DEFAULT = 60000;
static constexpr long   RECORD_MS_ARG_MAX = 60000;
// The recording goes out in blocks: one chunk per reading would be a packet
// each and hold the loop for seconds (see the session log route).
static constexpr size_t RECORD_BLOCK_BYTES = 1400;

static const char *const NO_LOCAL_ADC = "Only a NAU7802 or an HX711 can be recorded";

static bool localAdc() {
  const char *name = scaleHardwareName();
  return strcmp(name, "NAU7802") == 0 || strcmp(name, "HX711") == 0;
}

static long argLong(WebServer &srv, const char *name, long fallback) {
  return srv.hasArg(name) ? strtol(srv.arg(name).c_str(), nullptr, 10) : fallback;
}

// What is needed to compute the average again from the raw readings.
static String headerJson() {
  char b[288];
  snprintf(b, sizeof(b),
           "{\"state\":\"%s\",\"fw\":\"%s\",\"chip\":\"%s\",\"cal\":%.4f,\"zero\":%ld,"
           "\"zero0\":%ld,\"sample_ms\":%u,\"filter_n\":%u,\"every\":%d,\"ms\":%lu",
           scaleRecordStateName(), FW_VERSION, scaleHardwareName(), cal_factor, (long)zero_offset,
           (long)scaleRecordZeroAtStart(),
           (unsigned)SCALE_SAMPLE_MS, (unsigned)SCALE_FILTER_SIZE,
           scaleRecordEveryConversion() ? 1 : 0, (unsigned long)scaleRecordDurationMs());
  return String(b);
}

static void flushIfFull(WebServer &srv, String &block) {
  if (block.length() < RECORD_BLOCK_BYTES) return;
  srv.sendContent(block);
  block = "";
}

// samples: [t_ms, raw, avg_mg, flags]; marks: [t_ms, code, value].
static void streamRecording(WebServer &srv) {
  srv.setContentLength(CONTENT_LENGTH_UNKNOWN);
  srv.send(200, "application/json", "");
  String block = headerJson();
  block += F(",\"samples\":[");
  char item[64];
  ScaleRecordSample smp;
  for (size_t i = 0; scaleRecordSampleAt(i, &smp); i++) {
    snprintf(item, sizeof(item), "%s[%ld,%ld,%ld,%u]", i ? "," : "", (long)smp.t_ms,
             (long)smp.raw, (long)smp.avg_mg, (unsigned)smp.flags);
    block += item;
    flushIfFull(srv, block);
  }
  block += F("],\"marks\":[");
  ScaleRecordMark mk;
  for (size_t i = 0; scaleRecordMarkAt(i, &mk); i++) {
    snprintf(item, sizeof(item), "%s[%ld,%u,%ld]", i ? "," : "", (long)mk.t_ms,
             (unsigned)mk.code, (long)mk.value);
    block += item;
    flushIfFull(srv, block);
  }
  block += F("]}");
  srv.sendContent(block);
  srv.sendContent("");
}

void scaleRecordRoutes(WebServer &srv) {
  // ?ms=&all= : start a recording, all=0 for the average's readings only.
  srv.on("/api/scale/record", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_MAINT, T(STR_W_NAV_LOGS))) return;
    if (!localAdc()) {
      srv.send(409, "text/plain", NO_LOCAL_ADC);
      return;
    }
    const long ms = constrain(argLong(srv, "ms", RECORD_MS_DEFAULT), 1L, RECORD_MS_ARG_MAX);
    if (!scaleRecordStart((uint32_t)ms, argLong(srv, "all", 1) != 0)) {
      srv.send(503, "text/plain", "No PSRAM for the recording buffer");
      return;
    }
    srv.send(200, "application/json", "{\"state\":\"running\"}");
  });
  // While it runs only the state: streaming would hold the loop and leave a
  // gap in the very recording it reads.
  srv.on("/api/scale/record", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_MAINT, T(STR_W_NAV_LOGS))) return;
    if (scaleRecordState() != SCALE_REC_DONE) {
      srv.send(200, "application/json", headerJson() + "}");
      return;
    }
    streamRecording(srv);
  });
}
