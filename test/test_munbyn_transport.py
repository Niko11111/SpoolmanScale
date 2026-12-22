"""Run the BLE write session and the Munbyn driver on the host, against a fake radio.

The production ble_service.cpp is compiled as it is; the fake below stands in
for NimBLE and plays the printer: it reassembles the frames and answers.
"""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]

ARDUINO = r'''
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ESP_ARDUINO_VERSION_MAJOR 3
uint32_t millis();
void delay(uint32_t ms);
struct portMUX_TYPE {};
#define portMUX_INITIALIZER_UNLOCKED {}
inline void portENTER_CRITICAL(portMUX_TYPE*) {}
inline void portEXIT_CRITICAL(portMUX_TYPE*) {}
'''

NIMBLE = r'''
#pragma once
#include <functional>
#include <string>
#include <vector>
#include <Arduino.h>

struct NimBLEUUID {
  std::string text;
  NimBLEUUID(uint16_t u) { char b[8]; snprintf(b, sizeof(b), "%04x", u); text = b; }
  std::string toString() const { return text; }
  bool operator==(const NimBLEUUID& o) const { return text == o.text; }
};
struct NimBLEAddress {
  std::string text;
  NimBLEAddress(const std::string& t, uint8_t) : text(t) {}
  std::string toString() const { return text; }
};
struct NimBLERemoteCharacteristic {
  using Notify = std::function<void(NimBLERemoteCharacteristic*, uint8_t*, size_t, bool)>;
  uint16_t id;
  bool write, write_nr, notify;
  Notify callback;
  NimBLEUUID getUUID() const { return NimBLEUUID(id); }
  bool canRead() const { return false; }
  bool canIndicate() const { return false; }
  bool canWrite() const { return write; }
  bool canWriteNoResponse() const { return write_nr; }
  bool canNotify() const { return notify; }
  bool subscribe(bool, Notify f) { callback = f; return true; }
  bool writeValue(const uint8_t* data, size_t n, bool response);
};
struct NimBLERemoteService {
  uint16_t id;
  std::vector<NimBLERemoteCharacteristic*> chars;
  NimBLEUUID getUUID() const { return NimBLEUUID(id); }
  NimBLERemoteCharacteristic* getCharacteristic(const NimBLEUUID& u) {
    for (auto* c : chars) if (c->getUUID() == u) return c;
    return nullptr;
  }
  const std::vector<NimBLERemoteCharacteristic*>& getCharacteristics(bool) { return chars; }
};
struct NimBLEClient {
  bool up = false;
  void setConnectTimeout(uint32_t) {}
  bool connect(const NimBLEAddress&) { return up = true; }
  bool isConnected() const { return up; }
  bool disconnect() { up = false; return true; }
  int getLastError() const { return 0; }
  uint16_t getMTU() const { return 185; }
  std::vector<NimBLERemoteService*> services;
  const std::vector<NimBLERemoteService*>& getServices(bool) { return services; }
  NimBLERemoteService* getService(const NimBLEUUID& u) {
    for (auto* s : services) if (s->getUUID() == u) return s;
    return nullptr;
  }
  NimBLERemoteService* getService(const char*) { return nullptr; }
};
struct NimBLEAdvertisedDevice {
  std::string getName() const { return "RW403B-TEST"; }
  NimBLEAddress getAddress() const { return NimBLEAddress("aa:bb:cc:dd:ee:ff", 0); }
  int getRSSI() const { return -50; }
  uint8_t getAddressType() const { return 0; }
};
struct NimBLEScanCallbacks {
  virtual ~NimBLEScanCallbacks() {}
  virtual void onResult(const NimBLEAdvertisedDevice*) {}
};
struct NimBLEScan {
  NimBLEScanCallbacks* cb = nullptr;
  void setActiveScan(bool) {}
  void setDuplicateFilter(bool) {}
  void setMaxResults(uint8_t) {}
  void setScanCallbacks(NimBLEScanCallbacks* c) { cb = c; }
  void getResults(uint32_t, bool) { NimBLEAdvertisedDevice d; if (cb) cb->onResult(&d); }
  void clearResults() {}
  void stop() {}
};
struct NimBLEDevice {
  static bool init(const char*) { return true; }
  static void deinit(bool) {}
  static void setMTU(uint16_t) {}
  static NimBLEScan* getScan();
  static NimBLEClient* createClient();
  static void deleteClient(NimBLEClient*) {}
};
'''

STUBS = {
    "Arduino.h": ARDUINO,
    "NimBLEDevice.h": NIMBLE,
    "WiFi.h": "#pragma once\nstruct FakeWiFi { void setSleep(bool) {} };\nextern FakeWiFi WiFi;\n",
    "esp_heap_caps.h": "#pragma once\n#include <stdlib.h>\n#define MALLOC_CAP_SPIRAM 1\n#define MALLOC_CAP_INTERNAL 2\n"
                       "#define MALLOC_CAP_8BIT 4\ninline void* heap_caps_malloc(size_t n, int) { return malloc(n); }\n"
                       "inline void heap_caps_free(void* p) { free(p); }\n"
                       "inline size_t heap_caps_get_free_size(int) { return 1u << 20; }\n"
                       "inline size_t heap_caps_get_largest_free_block(int) { return 1u << 20; }\n",
    "nvs.h": "#pragma once\n#include <stdint.h>\ntypedef int nvs_handle_t;\n#define ESP_OK 0\n#define NVS_READONLY 0\n"
             "inline int nvs_open(const char*, int, nvs_handle_t*) { return ESP_OK; }\n"
             "inline int nvs_get_u8(nvs_handle_t, const char*, uint8_t* v) { *v = 1; return ESP_OK; }\n"
             "inline void nvs_close(nvs_handle_t) {}\n",
    "hardware/lvgl_mem.h": "#pragma once\n#define LVGL_MEM_INTERNAL_RESERVE (64u * 1024u)\n",
    "hardware/sd_logger.h": "#pragma once\nvoid logSD(const char*);\nvoid logSDf(const char*, ...);\n",
    "services/backend_job.h": "#pragma once\ninline bool backendListBusy() { return false; }\n",
    "services/breadcrumb.h": "#pragma once\ninline void crumbSet(const char*) {}\n",
    "services/prefs_store.h": "#pragma once\ninline bool prefsPutBool(const char*, bool) { return true; }\n",
    "services/user_options.h": "#pragma once\nextern bool g_ble_enabled;\n",
}

source = r'''
#include <Arduino.h>
#include <NimBLEDevice.h>
#include <WiFi.h>
#include <cassert>
#include "services/ble_service.h"
#include "services/munbyn_printer.h"
#include "services/phomemo_m_series.h"

FakeWiFi WiFi;
bool g_ble_enabled = true;
extern "C" bool bleInUse(void);
void logSD(const char*) {}
static bool s_awaited = false;
void logSDf(const char* text, ...) {
  if (!strncmp(text, "BLE: device done", 16) || !strncmp(text, "BLE: no done", 12)) s_awaited = true;
}

static uint32_t s_now = 0;
uint32_t millis() { return s_now; }
static void deliver();
void delay(uint32_t ms) { s_now += ms; deliver(); }

static NimBLEScan s_scan;
static NimBLEClient s_client;
NimBLEScan* NimBLEDevice::getScan() { return &s_scan; }
NimBLEClient* NimBLEDevice::createClient() { return &s_client; }

struct Write { uint16_t chr; bool response; std::vector<uint8_t> bytes; };
static std::vector<Write> s_writes;

static NimBLERemoteCharacteristic s_control{ 0xabf1, true, true, false, nullptr };
static NimBLERemoteCharacteristic s_notify{ 0xabf3, false, false, true, nullptr };
static NimBLERemoteCharacteristic s_data{ 0xabf4, false, true, false, nullptr };
static NimBLERemoteService s_munbyn{ 0xabf0, {} };
static NimBLERemoteCharacteristic s_ff02{ 0xff02, false, true, false, nullptr };
static NimBLERemoteCharacteristic s_ff03{ 0xff03, false, false, true, nullptr };
static NimBLERemoteService s_phomemo{ 0xff00, { &s_ff02, &s_ff03 } };

// The printer: what it does with each section, and at the end.
enum Mood { GOOD, SILENT_SECTION, ERROR_SECTION, SILENT_END, ERROR_END, DROPS_LINK, ACK_TWICE, DONE_EARLY,
            ERROR_MID, NO_PAPER, MUTE, STATUS_FOR_ACK, STATUS_FOR_CANCEL, REFUSES_CANCEL };
static Mood s_mood;
static int s_frames, s_ends;
static size_t s_image_bytes;
static std::vector<uint8_t> s_partial;
static bool s_phomemo_done = false;

// Answers come while the session waits, not from inside its write.
struct Note { uint32_t at; NimBLERemoteCharacteristic* chr; std::vector<uint8_t> bytes; };
static std::vector<Note> s_notes;
static uint32_t s_answer_ms = 300;
static void answer(NimBLERemoteCharacteristic* chr, const std::vector<uint8_t>& bytes) {
  s_notes.push_back({ s_now + s_answer_ms, chr, bytes });
}
static void deliver() {
  while (!s_notes.empty() && s_notes.front().at <= s_now) {
    Note n = s_notes.front();
    s_notes.erase(s_notes.begin());
    n.chr->callback(n.chr, n.bytes.data(), n.bytes.size(), true);
  }
}

static void say(uint8_t code, char info) {
  std::vector<uint8_t> f{ 0x55, 12, 0, 0, 8, 6, 0x10, 0xc8, 1, 0x1a, 5, 8, code, 0x12, 1, uint8_t(info) };
  uint8_t x = f[0] ^ f[1] ^ f[2];
  f[2] |= (x & 0x0C) << 4;
  f[3] = (x >> 4) & 3;
  for (size_t i = 4; i < f.size(); i++) x ^= f[i];
  f[3] |= x & 0xFC;
  answer(&s_notify, f);
}

// The status when asked, as in the captures: busy from the end frame on until
// the label is out. Nothing comes unasked.
static const uint32_t PRINT_MS = 1200;
static uint32_t s_ended_at;
static bool s_asked;
// What a job cut off inside a frame left the printer waiting for.
static size_t s_owed = 0;
// And the sections it had taken, which would print on the next label.
static int s_held = 0;
// Asleep, the printer loses what it gets; the label before keeps it busy.
static uint32_t s_deaf_until = 0, s_busy_until = 0;
static void sayStatus() {
  if (s_mood == MUTE) return;
  const bool printing = s_now < s_busy_until ||
                        (s_ends && (s_mood == SILENT_END || s_now - s_ended_at < PRINT_MS));
  const bool error = s_mood == NO_PAPER || (s_mood == ERROR_END && s_ends);
  std::vector<uint8_t> f{ 0x55, 10, 0, 0, 8, 1, 0x10, 0xc8, 1, 0x1a, 3, 0x4a, 1,
                          uint8_t(error ? '2' : printing ? '1' : '0') };
  uint8_t x = f[0] ^ f[1] ^ f[2];
  f[2] |= (x & 0x0C) << 4;
  f[3] = (x >> 4) & 3;
  for (size_t i = 4; i < f.size(); i++) x ^= f[i];
  f[3] |= x & 0xFC;
  answer(&s_notify, f);
}

static void onDataFrame(size_t n) {
  assert(s_held == 0);
  assert(s_asked);   // a printer just switched on takes no job without the query
  s_frames++;
  s_image_bytes += n;
  if (s_mood == ERROR_MID && s_frames == 25) say(10, '4');
  // The sections of a 832 x 240 raster end with these frames.
  const bool section_end = s_frames == 19 || s_frames == 38 || s_frames == 57 || s_frames == 64;
  if (!section_end) return;
  if (s_mood == STATUS_FOR_ACK && s_frames == 38) return sayStatus();
  if ((s_mood == SILENT_SECTION || s_mood == ACK_TWICE) && s_frames == 38) return;
  if (s_mood == ACK_TWICE) say(11, '2');
  if (s_mood == DONE_EARLY && s_frames == 19) sayStatus();
  if (s_mood == ERROR_SECTION && s_frames == 38) return say(10, '4');
  if (s_mood == DROPS_LINK && s_frames == 38) { s_client.up = false; return; }
  say(11, '2');
}

bool NimBLERemoteCharacteristic::writeValue(const uint8_t* d, size_t n, bool response) {
  s_writes.push_back({ id, response, { d, d + n } });
  if ((id == 0xabf1 || id == 0xabf4) && s_now < s_deaf_until) return true;
  if ((id == 0xabf1 || id == 0xabf4) && s_owed) {
    s_owed -= n < s_owed ? n : s_owed;
    return true;
  }
  if (id == 0xabf1) {
    if (d[5] == 1) {   // the event: 1 asks, 10 ends the job
      s_asked = true;
      sayStatus();
      return true;
    }
    if (d[5] == 5) {   // cancel
      if (s_mood == STATUS_FOR_CANCEL) { sayStatus(); return true; }
      const bool refused = s_mood == REFUSES_CANCEL;   // 500 in place of 200
      if (!refused) s_held = 0;
      std::vector<uint8_t> f = { 0x55, 0x05, 0x40, 0, 8, 5, 0x10, uint8_t(refused ? 0xf4 : 0xc8),
                                 uint8_t(refused ? 3 : 1) };
      uint8_t x = f[0] ^ f[1];
      f[3] = (x >> 4) & 3;
      for (size_t i = 4; i < f.size(); i++) x ^= f[i];
      f[3] |= x & 0xFC;
      f[2] = ((f[0] ^ f[1]) & 0x0C) << 4;
      answer(&s_notify, f);
      return true;
    }
    s_ends++;
    s_ended_at = s_now;
  }
  // The feed command ends a Phomemo job.
  if (id == 0xff02 && s_phomemo_done && n == 3 && d[1] == 0x4a) answer(&s_ff03, { 0x1a, 0x0f, 0x0c });
  if (id != 0xabf4) return true;
  // A write holds one frame's bytes only: a frame starts with a write.
  if (s_partial.empty()) assert(d[0] == 0x55);
  s_partial.insert(s_partial.end(), d, d + n);
  const size_t want = 4 + (s_partial[1] | (s_partial[2] & 0x3F) << 8);
  assert(s_partial.size() <= want);
  if (s_partial.size() == want) { onDataFrame(want); s_partial.clear(); }
  return true;
}

static BleWriteResult print(Mood mood) {
  s_mood = mood;
  s_frames = s_ends = 0;
  s_image_bytes = 0;
  s_partial.clear();
  s_asked = s_awaited = false;
  s_writes.clear();
  s_notes.clear();
  static std::vector<uint8_t> px(104 * 240, 0x5A);
  const LabelRaster image{ 832, 240, 104, px.data(), px.size(), 320, false };
  return munbynPrint("aa:bb:cc:dd:ee:ff", image, nullptr);
}

static void munbyn() {
  assert(print(GOOD) == BLE_WRITE_OK);
  assert(s_frames == 64 && s_ends == 1 && s_image_bytes == 26822);
  for (const Write& w : s_writes) {
    assert(w.bytes.size() <= 128);
    assert(w.response == (w.chr == 0xabf1));
  }
  // Asked first, and again until the label was out.
  assert(s_writes.back().chr == 0xabf1);
  assert(s_now - s_ended_at >= PRINT_MS);

  // The job before was cut off one byte into its longest frame.
  s_owed = 430;
  s_held = 2;
  assert(print(GOOD) == BLE_WRITE_OK && s_frames == 64);

  // Asleep for the first query, or still busy: nothing of the label is lost.
  s_deaf_until = s_now + 1500;
  assert(print(GOOD) == BLE_WRITE_OK && s_frames == 64);
  s_busy_until = s_now + 4000;
  assert(print(GOOD) == BLE_WRITE_OK && s_frames == 64 && s_ended_at > s_busy_until);
  // A late answer to a query is no acknowledgement of a section.
  assert(print(STATUS_FOR_ACK) == BLE_WRITE_FAILED && s_frames == 38 && s_ends == 0);

  // The same for the cancel, and a refused one ends the job as well.
  assert(print(STATUS_FOR_CANCEL) == BLE_WRITE_FAILED && s_frames == 0);
  assert(print(REFUSES_CANCEL) == BLE_WRITE_DEVICE_ERROR && s_frames == 0);

  // Out of paper, or no answer at all: known before the first image byte.
  assert(print(NO_PAPER) == BLE_WRITE_DEVICE_ERROR && s_frames == 0);
  assert(print(MUTE) == BLE_WRITE_FAILED && s_frames == 0);

  // An answer that comes just as the query is due again is the last word.
  s_answer_ms = 500;
  assert(print(NO_PAPER) == BLE_WRITE_DEVICE_ERROR && s_writes.size() == 1);
  assert(print(GOOD) == BLE_WRITE_OK);
  size_t after_end = 0;
  while (s_writes[s_writes.size() - 1 - after_end].bytes[5] != 10) after_end++;
  assert(after_end == 3);   // the label is out at 1200 ms, the third query says so
  s_answer_ms = 300;

  // No acknowledgement: nothing after that section, and never "printed".
  uint32_t from = s_now;
  assert(print(SILENT_SECTION) == BLE_WRITE_FAILED);
  assert(s_frames == 38 && s_ends == 0 && s_now - from >= 10000);

  assert(print(ERROR_SECTION) == BLE_WRITE_DEVICE_ERROR && s_frames == 38 && s_ends == 0);
  // An error within a section stops it there, without waiting for "done".
  assert(print(ERROR_MID) == BLE_WRITE_DEVICE_ERROR && s_frames < 38 && s_ends == 0);
  assert(!s_awaited);
  assert(print(ERROR_END) == BLE_WRITE_DEVICE_ERROR);
  assert(print(SILENT_END) == BLE_WRITE_SENT_UNCONFIRMED);
  assert(print(DROPS_LINK) == BLE_WRITE_FAILED && s_frames == 38 && s_ends == 0);
  // One section's second acknowledgement does not stand in for the next one's,
  // and a status sent before the job has ended does not confirm it.
  assert(print(ACK_TWICE) == BLE_WRITE_FAILED && s_frames == 38 && s_ends == 0);
  assert(print(DONE_EARLY) == BLE_WRITE_OK && s_now - s_ended_at >= PRINT_MS);
  assert(print(GOOD) == BLE_WRITE_OK);   // nothing of a failed job is left over

  // Without the control characteristic, or with no way to hear the printer,
  // not one byte goes out.
  s_notify.notify = false;
  assert(print(GOOD) == BLE_WRITE_NO_CHARACTERISTIC && s_writes.empty());
  s_notify.notify = true;
  s_munbyn.chars = { &s_data, &s_notify };
  assert(print(GOOD) == BLE_WRITE_NO_CHARACTERISTIC && s_writes.empty());
  s_munbyn.chars = { &s_control, &s_data, &s_notify };
}

// A printer that uses none of the new fields: one characteristic, no waits
// between blocks, done by the fixed bytes.
static void phomemo() {
  s_writes.clear();
  std::vector<uint8_t> px(72 * 80, 0x5A);
  const LabelRaster image{ 576, 80, 72, px.data(), px.size(), 320, false };
  const uint32_t from = s_now;
  assert(phomemoMSeriesPrint(PHOMEMO_M220, "aa:bb:cc:dd:ee:ff", image, nullptr, 0) ==
         BLE_WRITE_SENT_UNCONFIRMED);
  assert(s_now - from >= 15000);
  std::vector<uint8_t> sent;
  for (const Write& w : s_writes) {
    assert(w.chr == 0xff02 && !w.response);
    sent.insert(sent.end(), w.bytes.begin(), w.bytes.end());
  }
  assert(sent.size() == 2 + 5 + 8 + px.size() + 3);
  assert(sent[0] == 0x1b && sent[1] == 0x40 && sent[15] == 0x5A);

  s_phomemo_done = true;
  assert(phomemoMSeriesPrint(PHOMEMO_M220, "aa:bb:cc:dd:ee:ff", image, nullptr, 0) == BLE_WRITE_OK);
}

int main() {
  bleInUse();
  s_munbyn.chars = { &s_control, &s_data, &s_notify };
  s_client.services = { &s_munbyn, &s_phomemo };
  munbyn();
  phomemo();
}
'''

UNITS = ["ble_service.cpp", "munbyn_printer.cpp", "munbyn_frame.cpp", "phomemo_m_series.cpp"]

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    for name, text in STUBS.items():
        path = work / "stubs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    # A quoted include looks next to its own file first; copies keep the
    # stubs ahead of the real headers.
    for name in UNITS:
        (work / name).write_text((root / "src/services" / name).read_text(encoding="utf-8"), encoding="utf-8")
    (work / "test.cpp").write_text(source)
    binary = work / "test"
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-Wno-missing-field-initializers", "-fsanitize=address,undefined",
                    "-I", str(work / "stubs"), "-I", str(root / "src"),
                    *[str(work / n) for n in UNITS], str(work / "test.cpp"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("Munbyn transport tests passed")
