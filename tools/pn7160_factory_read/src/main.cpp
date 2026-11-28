// Read-only probe for a PN7160 that has never run the SpoolmanScale firmware.
//
// The Elechouse library writes its power (PMU_CFG) and RF settings into the
// chip's EEPROM at every start, so a chip that ran the firmware once has lost
// its factory values for good. This probe reads them first: it resets the
// chip keeping its configuration, then asks with CORE_GET_CONFIG and the NXP
// RF_GET_TRANSITION command. It never sends anything that writes: sendNci()
// refuses every command that is not on the read-only list below.
//
// Wiring as on the test WT32: I2C_EXT SDA 10 / SCL 11, VEN 14, IRQ 21, 0x28.
// The result is printed once at boot and again every 10 s, so a serial
// monitor opened late still sees it.
#include <Arduino.h>
#include <Wire.h>
#include <cstdarg>

// The framework libraries under ~/.pio3 are shared with the firmware build and
// were compiled with log_printf wrapped. This probe does not rebuild them (that
// would touch the firmware's toolchain state), it supplies the wrapper instead.
extern "C" int __wrap_log_printf(const char* fmt, ...) {
  va_list args;
  va_start(args, fmt);
  const int n = vprintf(fmt, args);
  va_end(args);
  return n;
}

static constexpr int8_t   PIN_SDA = 10;
static constexpr int8_t   PIN_SCL = 11;
static constexpr int8_t   PIN_VEN = 14;
static constexpr int8_t   PIN_IRQ = 21;
static constexpr uint8_t  PN7160_ADDR = 0x28;
static constexpr uint32_t I2C_HZ = 100000;
static constexpr uint16_t VEN_LOW_MS = 5;
static constexpr uint16_t VEN_SETTLE_MS = 10;
static constexpr uint16_t ANSWER_TIMEOUT_MS = 500;
static constexpr uint32_t REPRINT_EVERY_MS = 10000;
static constexpr size_t   FRAME_MAX = 3 + 255;
static constexpr int      WRITE_TRIES = 3;
static constexpr uint16_t WRITE_RETRY_MS = 5;

static String s_report;

// The values the library writes, for comparison: transition id and register
// offset of each entry of NxpNci_RF_CONF_3rdGen ("OM27160 demo kit").
struct Transition { uint8_t id; uint8_t offset; const char* lib_value; };
static const Transition LIB_TRANSITIONS[] = {
  {0x78, 0x0D, "02"},          {0x78, 0x14, "02"},
  {0x4C, 0x44, "65 09 00 00"}, {0x4C, 0x2D, "05 35 1E 01"},
  {0x82, 0x4A, "55 07 00 07"}, {0x44, 0x44, "03 04 C4 00"},
  {0x46, 0x30, "50 00 18 00"}, {0x48, 0x30, "50 00 18 00"},
  {0x4A, 0x30, "50 00 08 00"},
};

static void note(const String& line) {
  Serial.println(line);
  s_report += line;
  s_report += '\n';
}

static String hex(const uint8_t* data, size_t len) {
  String out;
  char b[4];
  for (size_t i = 0; i < len; i++) {
    snprintf(b, sizeof(b), i ? " %02X" : "%02X", data[i]);
    out += b;
  }
  return out;
}

// CORE_RESET, CORE_INIT, CORE_GET_CONFIG, NXP proprietary activation and
// RF_GET_TRANSITION. CORE_SET_CONFIG (20 02) and every other write is absent.
static bool isReadOnly(const uint8_t* cmd, size_t len) {
  if (len < 3) return false;
  const uint16_t gid_oid = (uint16_t)(cmd[0] << 8) | cmd[1];
  if (gid_oid == 0x2000) return len == 4 && cmd[3] == 0x00;   // reset, keep config
  return gid_oid == 0x2001 || gid_oid == 0x2003 || gid_oid == 0x2F02 || gid_oid == 0x2F14;
}

static size_t readFrame(uint8_t* frame) {
  if (Wire.requestFrom((uint16_t)PN7160_ADDR, (size_t)3) != 3) return 0;
  for (int i = 0; i < 3; i++) frame[i] = Wire.read();
  const uint8_t payload = frame[2];
  if (payload && Wire.requestFrom((uint16_t)PN7160_ADDR, (size_t)payload) != payload) return 0;
  for (uint8_t i = 0; i < payload; i++) frame[3 + i] = Wire.read();
  return 3 + payload;
}

// A chip just out of VEN or standby may not acknowledge the first write.
static bool writeCmd(const uint8_t* cmd, size_t len) {
  for (int attempt = 0; attempt < WRITE_TRIES; attempt++) {
    Wire.beginTransmission(PN7160_ADDR);
    Wire.write(cmd, len);
    if (Wire.endTransmission() == 0) return true;
    delay(WRITE_RETRY_MS);
  }
  return false;
}

// Sends one command and waits for its response (MT 0x40, same GID/OID).
// Notifications that arrive in between are noted, not taken as the answer.
static size_t sendNci(const char* what, const uint8_t* cmd, size_t len, uint8_t* rsp) {
  if (!isReadOnly(cmd, len)) {
    note(String("REFUSED (not read-only): ") + what);
    return 0;
  }
  if (!writeCmd(cmd, len)) {
    note(String(what) + ": no ACK on I2C");
    return 0;
  }
  const uint32_t start = millis();
  while (millis() - start < ANSWER_TIMEOUT_MS) {
    if (digitalRead(PIN_IRQ) != HIGH) { delay(1); continue; }
    const size_t n = readFrame(rsp);
    if (n == 0) continue;
    const bool answer = (rsp[0] & 0xE0) == 0x40 && (rsp[0] & 0x0F) == (cmd[0] & 0x0F) &&
                        rsp[1] == cmd[1];
    note(String(answer ? "  " : "  (ntf) ") + what + ": " + hex(rsp, n));
    if (answer) return n;
  }
  note(String(what) + ": no answer within timeout");
  return 0;
}

static void getConfig(const char* what, uint8_t tag_hi, uint8_t tag_lo) {
  const uint8_t cmd[] = {0x20, 0x03, 0x03, 0x01, tag_hi, tag_lo};
  uint8_t rsp[FRAME_MAX];
  sendNci(what, cmd, sizeof(cmd), rsp);
}

static void readTransitions() {
  note("RF transitions (id/offset: chip | library would write):");
  for (const Transition& t : LIB_TRANSITIONS) {
    const uint8_t cmd[] = {0x2F, 0x14, 0x02, t.id, t.offset};
    uint8_t rsp[FRAME_MAX];
    char what[48];
    snprintf(what, sizeof(what), "transition %02X/%02X (lib %s)", t.id, t.offset, t.lib_value);
    sendNci(what, cmd, sizeof(cmd), rsp);
  }
}

static void probe() {
  pinMode(PIN_IRQ, INPUT);
  pinMode(PIN_VEN, OUTPUT);
  digitalWrite(PIN_VEN, LOW);
  delay(VEN_LOW_MS);
  digitalWrite(PIN_VEN, HIGH);
  delay(VEN_SETTLE_MS);

  uint8_t rsp[FRAME_MAX];
  const uint8_t reset[] = {0x20, 0x00, 0x01, 0x00};
  const uint8_t init[] = {0x20, 0x01, 0x02, 0x00, 0x00};
  const uint8_t prop_act[] = {0x2F, 0x02, 0x00};
  note("== PN7160 factory read (read-only) ==");
  if (!sendNci("CORE_RESET keep config", reset, sizeof(reset), rsp)) return;
  delay(20);   // the reset notification (fw version) follows the response
  while (digitalRead(PIN_IRQ) == HIGH) {
    const size_t n = readFrame(rsp);
    if (!n) break;
    note("  (ntf) after reset: " + hex(rsp, n));
  }
  if (!sendNci("CORE_INIT", init, sizeof(init), rsp)) return;
  sendNci("NXP proprietary activation", prop_act, sizeof(prop_act), rsp);
  note("Config (response 40 03 len status count tag tag len values):");
  getConfig("PMU_CFG A0 0E (lib 5V: 11 01 01 01 00 00 00 40 00 D0 0C)", 0xA0, 0x0E);
  getConfig("CLOCK_SEL A0 03 (lib: 08)", 0xA0, 0x03);
  getConfig("DPC_CONFIG A0 0B (lib: not written)", 0xA0, 0x0B);
  getConfig("TAG_DETECTOR A0 40 (lib: 00)", 0xA0, 0x40);
  readTransitions();
  note("== done ==");
}

void setup() {
  Serial.begin(115200);
  delay(2000);   // USB CDC needs a moment before the first line is seen
  Wire.begin(PIN_SDA, PIN_SCL, I2C_HZ);
  probe();
}

void loop() {
  static uint32_t last = millis();
  if (millis() - last < REPRINT_EVERY_MS) return;
  last = millis();
  Serial.print("\n(repeat)\n");
  Serial.print(s_report);
}
