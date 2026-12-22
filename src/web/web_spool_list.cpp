#include "web/web_spool_list.h"

#include <Arduino.h>

#include "services/backend_job.h"
#include "web/web_jobs.h"

void webSpoolListSend(WebServer& srv) {
  // Start or collect. The list takes up to eight seconds to come in and
  // used to be fetched inside this handler, holding the loop task for
  // that long; it runs on the web worker now and the page asks again
  // until the answer is ready - 202 says "not yet".
  if (webJobState() == WJS_DONE && webJobKind() == WJ_SPOOLS) {
    const WebJobResult& r = webJobResult();
    if (!r.ok) {
      srv.send(200, "application/json",
               String("{\"error\":\"backend HTTP ") + r.code + "\"}");
    } else {
      srv.send(200, "application/json", r.body);
    }
    webJobTake();
    return;
  }
  if (webJobState() == WJS_RUNNING || backendJobState() == BJS_RUNNING) {
    // Ours, another job's, or the lookup's inventory on the backend
    // worker: the page asks again either way.
    srv.send(202, "application/json", "{\"pending\":true}");
    return;
  }
  if (webJobState() == WJS_DONE) {
    // The label page waits for a pick and for this list at the same time.
    if (webJobKind() == WJ_LABEL_SPOOL && !webJobLeftover()) {
      srv.send(202, "application/json", "{\"pending\":true}");
      return;
    }
    webJobTake();   // somebody else's leftover
  }
  if (!webJobStart(WJ_SPOOLS, nullptr, false)) {
    srv.send(200, "application/json", "{\"error\":\"busy\"}");
    return;
  }
  srv.send(202, "application/json", "{\"pending\":true}");
}
