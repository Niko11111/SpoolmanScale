// The settings page's NFC reset check, in the section System where the device
// has the row "Check NFC reset": whether the PN532's reset wire sits on pin 7
// (RSTPDN). Until it does, waking by tag stays locked, and the lock's hint
// sends people here. The probe holds a line low and talks to the reader over
// I2C, a bus that belongs to the loop task, so the route only asks for it
// (nfc_reset_probe_pending, the flag the device's row sets as well) and the
// page waits for the probe count to move. The device shows its own popup
// with the verdict either way.
#include "web/pages/page_config_nfc.h"

#include <Arduino.h>
#include <WebServer.h>
#include <string.h>

#include "app/deferred_actions.h"
#include "hardware/nfc.h"
#include "hardware/sd_logger.h"
#include "services/nfc_measure.h"
#include "services/nfc_reset.h"
#include "services/tag_write.h"
#include "ui/info_popup.h"
#include "web/web_access.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro, see page_tags.cpp.
#include "lang.h"

// How long the page waits for the loop to run the probe: it holds the line
// for a few ms and waits 100 ms for the reader, so one loop pass is plenty.
#define NFC_RESET_POLL_MS     400
#define NFC_RESET_POLL_TRIES  15

void nfcResetCard(String& h) {
  h += F("<div class='card wide'><h2>");
  h += T(STR_NFCRST_ROW);
  h += F("</h2>");
  // Pin 7 is the PN7160's VEN, and the probe would switch it off: the device
  // skips the probe for it, so the page does not offer one.
  if (nfcChip() == NFC_CHIP_PN7160) {
    h += F("<p class='hint'>");
    h += T(STR_W_NFCRST_PN7160);
    h += F("</p></div>");
    return;
  }
  h += F("<p class='hint'>");
  h += T(STR_W_NFCRST_NOTE);
  h += F("</p><div class='inrow' style='margin-top:12px'><button class='quiet' id='nr-b' type='button'>");
  h += T(STR_W_NFCRST_RUN);
  h += F("</button><span class='msg' id='nr-v'>");
  if (nfcResetVerified()) h += T(STR_NFCRST_ROW_DONE);
  h += F("</span></div><p class='hint' id='nr-r'></p>"
         "<button class='quiet' id='nr-rb' type='button' data-ic='pw' hidden>");
  h += T(STR_W_RESTART);
  h += F("</button></div>");
}

// A verdict as "Title. Text", the way the device's popup says it.
static void jsVerdict(String& h, int title, int text) {
  h += jsStr((String(T(title)) + ". " + T(text)).c_str());
}

// doRestart() comes from webShellRestartUi(), which the settings page brings.
// The verdict takes effect on the next start, hence the restart button when a
// line works that was not verified before. The texts are indexed by
// NfcResetOutcome (services/nfc_reset.h).
void nfcResetScript(String& h) {
  h += F("<script>(function(){const NR={res:[");
  jsVerdict(h, STR_NFCRST_OK_TITLE, STR_NFCRST_OK_TEXT);
  h += F(",");
  jsVerdict(h, STR_NFCRST_FAIL_TITLE, STR_NFCRST_FAIL_TEXT);
  h += F(",");
  jsVerdict(h, STR_NFCRST_NOREADER_TITLE, STR_NFCRST_NOREADER_TEXT);
  h += F(",");
  h += jsStr(T(STR_W_NFCRST_PN7160));
  h += F("],done:");
  h += jsStr(T(STR_NFCRST_ROW_DONE));
  h += F(",ms:");
  h += String(NFC_RESET_POLL_MS);
  h += F(",tries:");
  h += String(NFC_RESET_POLL_TRIES);
  h += F("};"
         "const b=$('nr-b');if(!b)return;"
         "function end(t){b.disabled=false;$('nr-r').textContent=t;}"
         "b.addEventListener('click',()=>{b.disabled=true;$('nr-r').textContent='';$('nr-rb').hidden=true;"
         // A busy scale answers 409 with the reason as text.
         "post('/api/nfcreset','').then(r=>{if(!r.ok||!r.json){end(r.text&&!r.json?r.text:WS.err);return;}"
         "const was=r.json.runs,before=r.json.ok;let n=0;"
         "const poll=()=>getJson('/api/nfcreset').then(d=>{"
         "if(d&&d.runs!==was){end(NR.res[d.res]||WS.err);$('nr-v').textContent=d.ok?NR.done:'';"
         "$('nr-rb').hidden=!(d.res===0&&!before);return;}"
         "if(++n<NR.tries)setTimeout(poll,NR.ms);else end(WS.err);});"
         "setTimeout(poll,NR.ms);});});"
         "$('nr-rb').addEventListener('click',doRestart);"
         "})();</script>");
}

static void sendState(WebServer& srv) {
  srv.send(200, "application/json",
           String("{\"runs\":") + String(nfcResetProbeRuns()) +
           ",\"res\":" + String((unsigned)nfcResetLastOutcome()) +
           ",\"ok\":" + (nfcResetVerified() ? "true" : "false") + "}");
}

// The device row is pressed from the System screen, with nothing else under
// way. From the browser the scale may be in the middle of something: a
// question on its display the verdict popup would replace, a tag write or a
// measurement that owns the reader the probe resets.
static bool scaleBusyForProbe() {
  return nfc_reset_probe_pending || isInfoPopupOpen() || nfcMeasureBusy() ||
         strcmp(tagWriteState(), "pending") == 0;
}

// GATE_CONFIG: the probe changes what the scale does at its next start and
// writes no tag or firmware.
void nfcResetRoutes(WebServer& srv) {
  srv.on("/api/nfcreset", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_SETTINGS))) return;
    sendState(srv);
  });
  srv.on("/api/nfcreset", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_SETTINGS))) return;
    if (scaleBusyForProbe()) {
      srv.send(409, "text/plain", T(STR_W_NFCRST_BUSY));
      return;
    }
    // Answered with the count before the probe, which the page then waits
    // to see move.
    nfc_reset_probe_pending = true;
    logSD("Web: NFC reset probe asked for");
    sendState(srv);
  });
}
