#include "services/munbyn_frame.h"

#include <string.h>

#define FRAME_START  0x55
#define FRAME_HEADER 4
#define FRAME_LEN_MAX 0x3FFF   // 14 bits

// MPSendMsg.eventType and MPRespondMsg.eventType.
#define EVENT_INFO   1
#define EVENT_PRINT  4
#define EVENT_CANCEL 5
#define EVENT_REPORT 6
#define EVENT_END    10

// Protobuf field numbers. Every message starts with its event.
enum MessageField : uint8_t { MSG_EVENT = 1, MSG_REPLY_CODE = 2, MSG_REPLY_DATA = 3, MSG_SEND_DATA = 5 };
enum CodeField : uint8_t { CODE_CODE = 1, CODE_INFO = 2 };
enum InfoField : uint8_t { INFO_STATUS = 9 };
enum PrintField : uint8_t {
  PRINT_PAGE = 1, PRINT_IMAGE = 2, PRINT_IMAGE_LENGTH = 3,          // of the whole raster
  PRINT_PACKETS = 4, PRINT_PACKET = 5,                              // in this section, from 1
  PRINT_WIDTH_MM = 6,                                               // a section's first packet only
  PRINT_SECTIONS = 7, PRINT_SECTION_LENGTH = 10, PRINT_SECTION = 12 // from 1
};

#define CODE_OK 200

// A report's code and what its info says.
#define REPORT_STATUS  10      // the status changed: its bits
#define REPORT_SECTION 11
#define SECTION_TAKEN  2
#define REPORT_STOPPED 13
#define PRINT_STOPPED  1

namespace {

// Appends protobuf fields; `ok` falls once something did not fit.
struct Writer {
  uint8_t* out;
  size_t cap;
  size_t len = 0;
  bool ok = true;

  void byte(uint8_t b) {
    if (len < cap) out[len++] = b;
    else ok = false;
  }
  void varint(uint32_t v) {
    for (; v > 0x7F; v >>= 7) byte(uint8_t(v) | 0x80);
    byte(uint8_t(v));
  }
  void number(uint8_t field, uint32_t v) { byte(uint8_t(field << 3)); varint(v); }
  // sint32: zigzag, which for a length is twice the value.
  void sint(uint8_t field, uint32_t v) { number(field, v << 1); }
  void bytes(uint8_t field, const uint8_t* data, size_t n) {
    byte(uint8_t(field << 3 | 2));
    varint(uint32_t(n));
    if (n > cap - len) { ok = false; return; }
    if (n) memcpy(out + len, data, n);
    len += n;
  }
};

struct Field { uint32_t number; uint32_t value; const uint8_t* data; };

// Walks protobuf fields; next() is false at the end and at the first field
// that does not read.
struct Reader {
  const uint8_t* at;
  const uint8_t* end;

  bool varint(uint32_t* v) {
    *v = 0;
    // Ten bytes at most: a negative number is sent as 64 bits.
    for (unsigned shift = 0; at < end && shift < 70; shift += 7) {
      const uint8_t b = *at++;
      if (shift < 32) *v |= uint32_t(b & 0x7F) << shift;
      if (!(b & 0x80)) return true;
    }
    return false;
  }
  bool next(Field* f) {
    uint32_t key;
    if (!varint(&key) || !varint(&f->value)) return false;
    f->number = key >> 3;
    f->data = nullptr;
    if ((key & 7) == 0) return true;
    if ((key & 7) != 2 || f->value > size_t(end - at)) return false;
    f->data = at;
    at += f->value;
    return true;
  }
};

}  // namespace

static size_t sectionBytes(const LabelRaster& image) {
  return MUNBYN_SECTION_BYTES - MUNBYN_SECTION_BYTES % image.width;
}

static size_t sectionLength(const LabelRaster& image, uint16_t section) {
  const size_t from = section * sectionBytes(image);
  if (from >= image.length) return 0;
  const size_t left = image.length - from;
  return left < sectionBytes(image) ? left : sectionBytes(image);
}

uint16_t munbynSectionCount(const LabelRaster& image) {
  const size_t n = sectionBytes(image);
  return uint16_t((image.length + n - 1) / n);
}

uint16_t munbynPacketCount(const LabelRaster& image, uint16_t section) {
  return uint16_t((sectionLength(image, section) + MUNBYN_PACKET_BYTES - 1) / MUNBYN_PACKET_BYTES);
}

static void frameHeader(const uint8_t* payload, size_t n, uint8_t out[FRAME_HEADER]) {
  out[0] = FRAME_START;
  out[1] = uint8_t(n);
  out[2] = uint8_t(n >> 8);
  uint8_t x = out[0] ^ out[1] ^ out[2];
  out[2] |= uint8_t((x & 0x0C) << 4);
  out[3] = (x >> 4) & 0x03;
  for (size_t i = 0; i < n; i++) x ^= payload[i];
  out[3] |= x & 0xFC;
}

// Puts the header in front of the payload already written behind it.
static size_t closeFrame(uint8_t* out, const Writer& w) {
  if (!w.ok || w.len > FRAME_LEN_MAX) return 0;
  frameHeader(out + FRAME_HEADER, w.len, out);
  return FRAME_HEADER + w.len;
}

size_t munbynPrintFrame(const LabelRaster& image, uint16_t section, uint16_t packet,
                        uint8_t* out, size_t cap) {
  const uint16_t packets = munbynPacketCount(image, section);
  if (packet >= packets || cap < FRAME_HEADER) return 0;
  const size_t section_len = sectionLength(image, section);
  const size_t from = size_t(packet) * MUNBYN_PACKET_BYTES;
  const size_t left = section_len - from;

  uint8_t message[MUNBYN_FRAME_MAX];
  Writer m{ message, sizeof(message) };
  m.number(PRINT_PAGE, 1);
  m.bytes(PRINT_IMAGE, image.pixels + section * sectionBytes(image) + from,
          left < MUNBYN_PACKET_BYTES ? left : MUNBYN_PACKET_BYTES);
  m.sint(PRINT_IMAGE_LENGTH, uint32_t(image.length));
  m.number(PRINT_PACKETS, packets);
  m.number(PRINT_PACKET, packet + 1);
  if (packet == 0) m.number(PRINT_WIDTH_MM, image.width / MUNBYN_DOTS_PER_MM);
  m.number(PRINT_SECTIONS, munbynSectionCount(image));
  m.sint(PRINT_SECTION_LENGTH, uint32_t(section_len));
  m.number(PRINT_SECTION, section + 1);
  if (!m.ok) return 0;

  Writer w{ out + FRAME_HEADER, cap - FRAME_HEADER };
  w.number(MSG_EVENT, EVENT_PRINT);
  w.bytes(MSG_SEND_DATA, message, m.len);
  return closeFrame(out, w);
}

static size_t eventFrame(uint8_t event, uint8_t* out, size_t cap) {
  if (cap < FRAME_HEADER) return 0;
  Writer w{ out + FRAME_HEADER, cap - FRAME_HEADER };
  w.number(MSG_EVENT, event);
  return closeFrame(out, w);
}

size_t munbynEndFrame(uint8_t* out, size_t cap) { return eventFrame(EVENT_END, out, cap); }
size_t munbynCancelFrame(uint8_t* out, size_t cap) { return eventFrame(EVENT_CANCEL, out, cap); }

size_t munbynStatusFrame(uint8_t* out, size_t cap) {
  if (cap < MUNBYN_STATUS_BYTES) return 0;
  // Two bytes for the event, two for the padding's own tag and length.
  static const uint8_t PADDING[MUNBYN_STATUS_BYTES - FRAME_HEADER - 4] = {};
  Writer w{ out + FRAME_HEADER, cap - FRAME_HEADER };
  w.number(MSG_EVENT, EVENT_INFO);
  w.bytes(MSG_SEND_DATA, PADDING, sizeof(PADDING));
  return closeFrame(out, w);
}

// The status comes as decimal text, at most three digits for its nine bits.
static bool readNumber(const Field& text, uint16_t* out) {
  if (text.value < 1 || text.value > 3) return false;
  *out = 0;
  for (uint32_t i = 0; i < text.value; i++) {
    if (text.data[i] < '0' || text.data[i] > '9') return false;
    *out = uint16_t(*out * 10 + (text.data[i] - '0'));
  }
  return true;
}

static void takeStatus(uint16_t status, MunbynReport* report) {
  report->status |= status;   // two in one notification: neither hides the other
  if (status & MUNBYN_STATUS_ERRORS) report->failed = true;
}

static void readInfo(const Field& info, MunbynReport* report) {
  Reader r{ info.data, info.data + info.value };
  uint16_t status;
  for (Field f; r.next(&f);) {
    if (f.number != INFO_STATUS || !f.data || !readNumber(f, &status)) continue;
    report->status_known = true;
    takeStatus(status, report);
  }
}

static void readCode(const Field& message, MunbynReport* report) {
  uint32_t code = 0;
  uint16_t info = 0;
  bool known = false;
  Reader r{ message.data, message.data + message.value };
  for (Field f; r.next(&f);) {
    if (f.number == CODE_CODE && !f.data) code = f.value;
    if (f.number == CODE_INFO && f.data) known = readNumber(f, &info);
  }
  if (!known) return;
  if (code == REPORT_SECTION && info == SECTION_TAKEN) report->section_taken = true;
  if (code == REPORT_STATUS) takeStatus(info, report);
  if (code == REPORT_STOPPED && info == PRINT_STOPPED) report->failed = true;
}

static void readMessage(const uint8_t* payload, size_t n, MunbynReport* report) {
  uint32_t event = 0, code = 0;   // protobuf leaves a 0 out
  Field data{};
  Reader r{ payload, payload + n };
  for (Field f; r.next(&f);) {
    if (f.number == MSG_EVENT && !f.data) event = f.value;
    if (f.number == MSG_REPLY_CODE && !f.data) code = f.value;
    if (f.number == MSG_REPLY_DATA && f.data) data = f;
  }
  if ((event == EVENT_PRINT || event == EVENT_CANCEL) && code != CODE_OK) report->failed = true;
  if (event == EVENT_CANCEL && code == CODE_OK) report->cancelled = true;
  if (event == EVENT_INFO && data.data) readInfo(data, report);
  if (event == EVENT_REPORT && data.data) readCode(data, report);
}

MunbynReport munbynReadReport(const uint8_t* data, size_t len) {
  MunbynReport report{};
  while (len >= FRAME_HEADER && data[0] == FRAME_START) {
    const size_t n = data[1] | size_t(data[2] & 0x3F) << 8;
    if (n > len - FRAME_HEADER) break;
    uint8_t header[FRAME_HEADER];
    frameHeader(data + FRAME_HEADER, n, header);
    if (memcmp(header, data, FRAME_HEADER) != 0) break;
    readMessage(data + FRAME_HEADER, n, &report);
    data += FRAME_HEADER + n;
    len -= FRAME_HEADER + n;
  }
  return report;
}
