// Bench test for the PN7160 transmitter supply (TVDD).
//
// Sets one byte of PMU_CFG (A0 0E), the TX-LDO voltage, to TEST_TXLDO and
// leaves every other byte as the chip has it. The point on the module that
// follows the change is TVDD; a multimeter reading that does not move was
// taken somewhere else. 0x22 is 3.6 V in both nibbles, so the result does not
// depend on which nibble the chip uses, and lower is the safe direction: less
// transmitter voltage, less field, nothing more.
//
// Afterwards the chip polls for NFC-A tags so the transmitter runs while the
// voltage is measured. The SpoolmanScale firmware writes its own PMU_CFG at
// every start, so flashing it back undoes this test.
//
// Wiring as on the test WT32: I2C_EXT SDA 10 / SCL 11, VEN 14, IRQ 21, 0x28.
#include <Arduino.h>
#include <Wire.h>
#include <cstdarg>

// See tools/pn7160_factory_read: the shared framework libraries expect it.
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
static constexpr uint16_t RESET_NTF_WAIT_MS = 20;
static constexpr uint32_t REPRINT_EVERY_MS = 10000;
static constexpr size_t   FRAME_MAX = 3 + 255;
static constexpr int      WRITE_TRIES = 3;
static constexpr uint16_t WRITE_RETRY_MS = 5;

// The test value and where it sits: PMU_CFG holds 11 bytes, the TX-LDO
// voltage is byte 7 (UM11495; the library writes 0x40 there).
static constexpr uint8_t TEST_TXLDO = 0x22;
static constexpr size_t  PMU_LEN = 11;
static constexpr size_t  PMU_TXLDO_BYTE = 7;
// Offset of the first value byte in a CORE_GET_CONFIG answer for one
// parameter with a two-byte id: 40 03 len status count A0 0E vlen values.
static constexpr size_t  GET_CONFIG_VALUES_AT = 8;

static String s_report;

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

static size_t readFrame(uint8_t* frame) {
  if (Wire.requestFrom((uint16_t)PN7160_ADDR, (size_t)3) != 3) return 0;
  for (int i = 0; i < 3; i++) frame[i] = Wire.read();
  const uint8_t payload = frame[2];
  if (payload && Wire.requestFrom((uint16_t)PN7160_ADDR, (size_t)payload) != payload) return 0;
  for (uint8_t i = 0; i < payload; i++) frame[3 + i] = Wire.read();
  return 3 + payload;
}

static bool writeCmd(const uint8_t* cmd, size_t len) {
  for (int attempt = 0; attempt < WRITE_TRIES; attempt++) {
    Wire.beginTransmission(PN7160_ADDR);
    Wire.write(cmd, len);
    if (Wire.endTransmission() == 0) return true;
    delay(WRITE_RETRY_MS);
  }
  return false;
}

// Sends one command and waits for its response; notifications in between are
// printed, not taken as the answer.
static size_t sendNci(const char* what, const uint8_t* cmd, size_t len, uint8_t* rsp) {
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

// VEN cycle, reset keeping the configuration, init, NXP proprietary commands.
static bool startChip() {
  digitalWrite(PIN_VEN, LOW);
  delay(VEN_LOW_MS);
  digitalWrite(PIN_VEN, HIGH);
  delay(VEN_SETTLE_MS);
  uint8_t rsp[FRAME_MAX];
  const uint8_t reset[] = {0x20, 0x00, 0x01, 0x00};
  const uint8_t init[] = {0x20, 0x01, 0x02, 0x00, 0x00};
  const uint8_t prop_act[] = {0x2F, 0x02, 0x00};
  if (!sendNci("CORE_RESET keep config", reset, sizeof(reset), rsp)) return false;
  delay(RESET_NTF_WAIT_MS);
  while (digitalRead(PIN_IRQ) == HIGH && readFrame(rsp)) {}
  if (!sendNci("CORE_INIT", init, sizeof(init), rsp)) return false;
  return sendNci("NXP proprietary activation", prop_act, sizeof(prop_act), rsp) != 0;
}

// The 11 PMU_CFG bytes as the chip has them now; false when the answer does
// not have that shape.
static bool readPmu(const char* what, uint8_t pmu[PMU_LEN]) {
  const uint8_t cmd[] = {0x20, 0x03, 0x03, 0x01, 0xA0, 0x0E};
  uint8_t rsp[FRAME_MAX];
  const size_t n = sendNci(what, cmd, sizeof(cmd), rsp);
  if (n != GET_CONFIG_VALUES_AT + PMU_LEN || rsp[3] != 0x00 || rsp[7] != PMU_LEN) return false;
  memcpy(pmu, rsp + GET_CONFIG_VALUES_AT, PMU_LEN);
  return true;
}

static bool writePmu(const uint8_t pmu[PMU_LEN]) {
  uint8_t cmd[7 + PMU_LEN] = {0x20, 0x02, (uint8_t)(4 + PMU_LEN), 0x01, 0xA0, 0x0E, (uint8_t)PMU_LEN};
  memcpy(cmd + 7, pmu, PMU_LEN);
  uint8_t rsp[FRAME_MAX];
  const size_t n = sendNci("CORE_SET_CONFIG PMU_CFG", cmd, sizeof(cmd), rsp);
  return n >= 4 && rsp[3] == 0x00;
}

// Poll NFC-A so the transmitter runs while TVDD is measured.
static void startPolling() {
  const uint8_t discover[] = {0x21, 0x03, 0x03, 0x01, 0x00, 0x01};
  uint8_t rsp[FRAME_MAX];
  sendNci("RF_DISCOVER NFC-A", discover, sizeof(discover), rsp);
}

static void runTest() {
  note("== PN7160 TVDD test: TX-LDO byte only ==");
  if (!startChip()) { note("chip did not start, nothing changed"); return; }
  uint8_t pmu[PMU_LEN];
  if (!readPmu("PMU_CFG before", pmu)) { note("PMU_CFG not readable, nothing changed"); return; }
  note("before: " + hex(pmu, PMU_LEN));
  if (pmu[PMU_TXLDO_BYTE] != TEST_TXLDO) {
    pmu[PMU_TXLDO_BYTE] = TEST_TXLDO;
    if (!writePmu(pmu)) { note("write refused"); return; }
    if (!startChip()) { note("chip did not restart after the write"); return; }
  }
  uint8_t now[PMU_LEN];
  if (readPmu("PMU_CFG after", now)) note("after:  " + hex(now, PMU_LEN));
  startPolling();
  note("== polling: measure TVDD now (expected about 3.6 V) ==");
}

void setup() {
  Serial.begin(115200);
  delay(2000);
  pinMode(PIN_IRQ, INPUT);
  pinMode(PIN_VEN, OUTPUT);
  Wire.begin(PIN_SDA, PIN_SCL, I2C_HZ);
  runTest();
}

void loop() {
  // Drain notifications (tag activation and so on) so IRQ does not stay high.
  if (digitalRead(PIN_IRQ) == HIGH) {
    uint8_t frame[FRAME_MAX];
    readFrame(frame);
  }
  static uint32_t last = millis();
  if (millis() - last < REPRINT_EVERY_MS) return;
  last = millis();
  Serial.print("\n(repeat)\n");
  Serial.print(s_report);
}
