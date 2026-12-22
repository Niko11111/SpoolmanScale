#pragma once

// ArduinoJson ahead of lang.h, whose T() macro it would otherwise meet.
#include <ArduinoJson.h>

#include "services/label_render.h"

// ============================================================
//  A LABEL'S DATA OUT OF A SPOOL AS THE BACKEND SENT IT
//
//  The mappings of all three backends hand a spool over in
//  Spoolman's shape, so there is one reading of it. Touches no
//  state of the scan and no localtime(), so a worker task may
//  call it. Used by the scanned spool, for what the scan leaves
//  open (app/label_spool.cpp), and by the one picked in the
//  browser, for everything (app/label_pick.cpp).
// ============================================================

// What the backend adds to the scan: the dates, the temperatures, the
// drying and the colour's name. One request brings them all, so they travel
// together.
struct LabelExtras {
  char first[12], added[12];
  int16_t nozzle_min, nozzle_max, bed;
  int16_t dry_c, dry_h;
  char page_url[LABEL_QR_LEN];
  char color_name[LABEL_LINE_LEN];
};

void labelExtrasFromJson(JsonObjectConst spool, LabelExtras* out);
void labelExtrasInto(SpoolLabelData* d, const LabelExtras& e);

// The whole label, the extras included. Only the last drying stays open: its
// instant needs the local day, see label_pick.cpp. False without an id.
bool labelSpoolFromJson(JsonObjectConst spool, SpoolLabelData* out);
