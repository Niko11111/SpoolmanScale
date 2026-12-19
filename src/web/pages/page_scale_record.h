#pragma once

#include <WebServer.h>

// The maintenance routes for recording a NAU7802 or HX711 (scale_record.h):
// start a recording, fetch it once it has ended. No page of their own;
// configScaleRoutes() registers them. Behind GATE_MAINT, like the logs.
void scaleRecordRoutes(WebServer &srv);
