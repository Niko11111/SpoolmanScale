#pragma once

#include <Arduino.h>
#include <WebServer.h>

// The NFC reset check of the settings page (page_config_nfc.cpp): its card in
// the section System, its script, and GET and POST /api/nfcreset.
// page_config.cpp calls all three.
void nfcResetCard(String& h);
void nfcResetScript(String& h);
void nfcResetRoutes(WebServer& srv);
