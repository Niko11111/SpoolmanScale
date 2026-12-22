#pragma once

#include <stdint.h>

#include "services/ble_service.h"
#include "services/label_raster.h"

// ============================================================
//  MUNBYN LABEL PRINTERS OVER BLE
//
//  The RW403B, a 4 inch shipping label printer. The bytes are in
//  services/munbyn_frame.h; this sends them: the raster on one
//  characteristic, the end of the job on another, and between two
//  sections it waits for the printer to take the first. Before the first
//  one it wakes the printer and clears what a lost job left in it. After the last
//  one it asks for the status until the label is out.
//
//  The printer centres the row it gets on a fixed point of its head,
//  so the row is always as wide as the head and the label's place in
//  it is the per-printer offset. On the one measured, the 40 mm roll
//  runs 17 dots to the right of that point.
// ============================================================

#define MUNBYN_SERVICE_UUID 0xabf0
#define MUNBYN_CONTROL_UUID 0xabf1
#define MUNBYN_NOTIFY_UUID  0xabf3
#define MUNBYN_DATA_UUID    0xabf4

// Blocking, from appLoop() only. BLE_WRITE_DEVICE_ERROR when the printer
// reported one; its code is in the log.
BleWriteResult munbynPrint(const char* address, const LabelRaster& image, BleProgressFn progress);
