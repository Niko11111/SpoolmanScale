#include "web_sleep_test.h"

#include "services/sleep_cut_rules.h"
#include "services/sleep_cuts.h"
#include "web/web_access.h"

// Last: T() is a macro, and ArduinoJson uses T as a template parameter.
#include "lang.h"

#define SLEEP_TEST_JSON_LEN 192

static void sendMask(WebServer& srv) {
  char out[SLEEP_TEST_JSON_LEN];
  snprintf(out, sizeof(out),
           "{\"mask\":%u,\"bits\":{\"reader\":%u,\"scale\":%u,\"panel\":%u,\"reader_soft\":%u}}",
           sleepCutsMask(), SLEEP_CUT_READER, SLEEP_CUT_SCALE, SLEEP_CUT_PANEL,
           SLEEP_CUT_READER_SOFT);
  srv.send(200, "application/json", out);
}

void sleepTestRoutes(WebServer& srv) {
  srv.on("/api/sleepcuts", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_MAINT, T(STR_W_NAV_LOGS))) return;
    sendMask(srv);
  });
  srv.on("/api/sleepcuts", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_MAINT, T(STR_W_NAV_LOGS))) return;
    const long mask = srv.hasArg("mask") ? srv.arg("mask").toInt() : -1;
    if (mask < 0 || mask > SLEEP_CUT_KNOWN || !sleepCutsSet((uint8_t)mask)) {
      srv.send(400, "application/json", "{\"error\":\"mask is 0-15\"}");
      return;
    }
    sendMask(srv);
  });
}
