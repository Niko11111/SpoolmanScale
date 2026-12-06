#pragma once

#include <WebServer.h>

// Maintenance routes for measuring the deep sleep current, without a page of
// their own. Registered by the logs page, like the NFC test routes.
//
// GET  /api/sleepcuts          the mask in force and what each bit switches off.
// POST /api/sleepcuts?mask=7   stores the mask (0-15, bits in
//                              services/sleep_cut_rules.h); 0 is the sleep as
//                              it always was. Taken at the next deep sleep,
//                              e.g. POST /api/nfc/sleep. Maintenance gate.
void sleepTestRoutes(WebServer& srv);
