#include "services/munbyn_printer.h"

#include <stdlib.h>

#include <esp_heap_caps.h>
#include "hardware/sd_logger.h"
#include "services/munbyn_frame.h"

// How long the printer may take to accept a section or the cancel, in ms.
#define MUNBYN_SECTION_WAIT_MS 10000
// How long it may take to wake up, or to finish the label before, in ms.
#define MUNBYN_READY_WAIT_MS   10000
// How long after the last byte the label may take to come out, in ms.
#define MUNBYN_DONE_WAIT_MS    15000

// Written on the BLE host task, read after the session has closed.
static volatile uint16_t s_error = 0;
// Which answer moves the job on. A late one to a repeated query never stands
// in for a section's acknowledgement.
enum MunbynStep : uint8_t { STEP_WAKE, STEP_CLEAR, STEP_SEND };
static volatile MunbynStep s_step = STEP_WAKE;

static uint8_t onNote(const uint8_t* data, size_t len) {
  const MunbynReport r = munbynReadReport(data, len);
  if (r.failed) s_error = r.status;
  const bool idle = r.status_known && !r.status;
  const bool go_on = s_step == STEP_WAKE ? idle : s_step == STEP_CLEAR ? r.cancelled : r.section_taken;
  if (go_on && s_step != STEP_SEND) s_step = s_step == STEP_WAKE ? STEP_CLEAR : STEP_SEND;
  return (go_on ? BLE_NOTE_ACK : 0) | (idle ? BLE_NOTE_DONE : 0) | (r.failed ? BLE_NOTE_ERROR : 0);
}

static void* bigAlloc(size_t n) {
  void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM);
  return p ? p : malloc(n);
}

// One block per frame, so a write never carries the end of one frame and the
// start of the next. Returns the number of blocks, 0 when a frame failed.
static int buildJob(const LabelRaster& image, const BleBlock& ask, uint8_t* frames, BleBlock* blocks) {
  int n = 0;
  blocks[n] = ask;
  blocks[n].ack_wait_ms = MUNBYN_READY_WAIT_MS;
  blocks[n++].repeat = true;
  const size_t cancel = munbynCancelFrame(frames, MUNBYN_FRAME_MAX);
  if (!cancel) return 0;
  blocks[n++] = BleBlock{ frames, cancel, MUNBYN_CONTROL_UUID, MUNBYN_SECTION_WAIT_MS };
  frames += cancel;
  const uint16_t sections = munbynSectionCount(image);
  for (uint16_t s = 0; s < sections; s++) {
    const uint16_t packets = munbynPacketCount(image, s);
    for (uint16_t p = 0; p < packets; p++, n++) {
      const size_t len = munbynPrintFrame(image, s, p, frames, MUNBYN_FRAME_MAX);
      if (!len) return 0;
      blocks[n] = BleBlock{ frames, len };
      if (p + 1 == packets) blocks[n].ack_wait_ms = MUNBYN_SECTION_WAIT_MS;
      frames += len;
    }
  }
  const size_t len = munbynEndFrame(frames, MUNBYN_FRAME_MAX);
  if (!len) return 0;
  blocks[n] = BleBlock{ frames, len, MUNBYN_CONTROL_UUID };
  return n + 1;
}

BleWriteResult munbynPrint(const char* address, const LabelRaster& image, BleProgressFn progress) {
  if (!address || !address[0] || !labelRasterValid(image)) return BLE_WRITE_FAILED;
  size_t count = 3;   // the status query, the cancel and the end frame
  for (uint16_t s = 0; s < munbynSectionCount(image); s++) count += munbynPacketCount(image, s);

  uint8_t* frames = (uint8_t*)bigAlloc(count * MUNBYN_FRAME_MAX);
  BleBlock* blocks = (BleBlock*)bigAlloc(count * sizeof(BleBlock));
  // Static like the BleDone that names it.
  static uint8_t s_ask_frame[MUNBYN_STATUS_BYTES];
  static BleBlock s_ask;
  s_ask = BleBlock{ s_ask_frame, munbynStatusFrame(s_ask_frame, sizeof(s_ask_frame)),
                    MUNBYN_CONTROL_UUID };
  BleWriteResult r = BLE_WRITE_FAILED;
  if (!frames || !blocks) {
    logSDf("Munbyn: no memory for %u frames", (unsigned)count);
  } else if (const int n = buildJob(image, s_ask, frames, blocks)) {
    logSDf("Munbyn: %ux%u dots (%u bytes) in %u sections, %d frames to %s", (unsigned)image.width,
           (unsigned)image.height, (unsigned)image.length, (unsigned)munbynSectionCount(image), n,
           address);
    s_error = 0;
    s_step = STEP_WAKE;
    static const BleDone AWAIT = { MUNBYN_NOTIFY_UUID, nullptr, 0, MUNBYN_DONE_WAIT_MS, 0, 0, onNote,
                                   &s_ask };
    r = bleWriteBlocks(address, MUNBYN_SERVICE_UUID, MUNBYN_DATA_UUID, blocks, n, progress, &AWAIT);
    if (r == BLE_WRITE_DEVICE_ERROR)
      logSDf("Munbyn: the printer reports an error, status 0x%02X", (unsigned)s_error);
  }
  heap_caps_free(blocks);
  heap_caps_free(frames);
  return r;
}
