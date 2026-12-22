#pragma once

#include <stddef.h>
#include <stdint.h>

#include "services/label_raster.h"

// ============================================================
//  MUNBYN FRAMES
//
//  What a Munbyn RW403B takes over BLE: protobuf messages in a frame of
//  their own, 0x55, a length and a checksum spread over the header's spare
//  bits. Read out of Munbyn's web editor (editor.munbyn.com) and checked on
//  paper. Over USB and Bluetooth Classic the same printer takes
//  TSPL; over BLE it ignores it.
//
//  A raster goes out in sections of whole rows, each section in packets.
//  The printer acknowledges every section. It does not say when the label is
//  out, but its status does: busy while it prints, 0 again after. A job
//  starts with a status query too, as in the vendor's editor: after a minute
//  of rest the printer can lose the first bytes it gets (measured
//  22.12.2026), so nothing of the label goes out before it has answered.
//  Pure: no Arduino, no Bluetooth.
// ============================================================

#define MUNBYN_DOTS_PER_MM   8
// Image bytes in one packet, as the vendor's editor cuts them.
#define MUNBYN_PACKET_BYTES  400
// The printer's section buffer; a section is the whole rows that fit in it.
#define MUNBYN_SECTION_BYTES 8192
// Room for one frame: the image bytes, the frame header and every field.
#define MUNBYN_FRAME_MAX     (MUNBYN_PACKET_BYTES + 64)

uint16_t munbynSectionCount(const LabelRaster& image);
uint16_t munbynPacketCount(const LabelRaster& image, uint16_t section);

// One packet of the raster as a frame; section and packet count from 0.
// Returns the frame's length, 0 when it does not fit or there is no such packet.
size_t munbynPrintFrame(const LabelRaster& image, uint16_t section, uint16_t packet,
                        uint8_t* out, size_t cap);
// The frame that ends the job. Returns its length, 0 when it does not fit.
size_t munbynEndFrame(uint8_t* out, size_t cap);
// Cancels what the printer still holds. A job cut off by a lost link leaves the
// sections already taken, and they come out on top of the next label, whose
// end then moves on to the one after (seen on paper 22.12.2026).
size_t munbynCancelFrame(uint8_t* out, size_t cap);

// Asks for the device info, which carries the status. Padded to the size of
// one BLE write with a field the query does not use: a job cut off inside a
// frame leaves the printer waiting for the rest, and it swallows what comes
// next. Repeated, this fills up the longest frame in four writes.
#define MUNBYN_STATUS_BYTES 128
size_t munbynStatusFrame(uint8_t* out, size_t cap);

// The status bits, from the vendor's editor. Seen on paper: 0 and busy.
#define MUNBYN_STATUS_BUSY   0x001
#define MUNBYN_STATUS_ERRORS 0x0FE   // no paper, cache full, cover open, jam,
                                     // head too hot, battery low, motor too hot

struct MunbynReport {
  bool section_taken;   // ready for the next section
  bool cancelled;       // an answer to munbynCancelFrame()
  bool status_known;    // an answer to munbynStatusFrame()
  bool failed;          // an error, or the job refused
  uint16_t status;      // the bits above, with status_known or failed
};
// Reads a notification, which can carry several frames back to back. What
// does not read as a frame ends it; reports it does not know are left out.
MunbynReport munbynReadReport(const uint8_t* data, size_t len);
