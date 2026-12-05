#include "nfc_pn532.h"

#include <Adafruit_PN532.h>
#include <string.h>

#include "app_config.h"
#include "hardware/i2c_scan.h"
#include "hardware/nfc.h"
#include "hardware/nfc_rf_counts.h"
#include "hardware/sd_logger.h"

static Adafruit_PN532* nfc = nullptr;
static constexpr uint8_t MIFARE_SECTOR_READ_ATTEMPTS = 3;

// Remembered so the reader can be brought back up without the caller having to
// hand the wiring in again - see nfcHardwareReinit().
static TwoWire* nfc_wire = nullptr;
static int8_t   nfc_reset_pin = -1;

// What the tag commands since the last pn532RfCountsTake() came to, by cause.
// Diagnostics only: nothing decides on these.
static NfcRfCounts s_rf = {};

// Tag commands in a row that got no answer frame at all. At
// PN532_SILENT_COMMANDS_GIVE_UP a sector or page read stops instead of
// spending two 1 s library waits on every remaining command; any answer, a
// poll that finds a tag or a fresh start clears it. Writes do not look at it.
static uint8_t s_silent_in_row = 0;

// An ACK frame sent by the host aborts whatever the PN532 is working on.
static const uint8_t PN532_ABORT_FRAME[] = { 0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00 };
// Time for the PN532 to drop the aborted command before the next one arrives,
// as in ESPoolBuddy PR #93 on the same chip.
static constexpr uint32_t PN532_ABORT_SETTLE_MS = 10;
// Enough for any answer the loop's search can leave waiting. A waiting answer
// is read whole, its ready byte and frame in one transaction: split into a
// ready read and a frame read, the PN532 hung the bus about once a minute in
// SpoolEase (ESPoolBuddy PR #93). The one-byte ready probe before it is the
// same poll the library sends.
static constexpr uint8_t PN532_STALE_ANSWER_READ_LEN = 64;
// The pause between begin() and the first command, unchanged since the start.
static constexpr uint32_t PN532_BEGIN_SETTLE_MS = 100;

// Hardening, not a fix for a fault measured here: a restart of the ESP alone
// (OTA, crash, /api/restart) leaves the PN532 as it was, an answer may be
// waiting or the scan's tag search still running, which never ends by itself.
// On most scales the reset wire sits on RSTO rather than RSTPDN, so begin()'s
// reset pulse does not reach the chip. SpoolEase found its reader stuck on 13
// of 30 warm restarts without this; ESPoolBuddy came up clean either way.
// Runs before begin(), whose wakeup() already sends SAMConfig.
static void pn532DropPendingAndAbort() {
  if (!nfc_wire) return;
  uint8_t status = 0;
  if (nfc_wire->requestFrom((uint8_t)PN532_I2C_ADDRESS, (uint8_t)1) == 1) status = nfc_wire->read();
  if (status == PN532_I2C_READY) {
    nfc_wire->requestFrom((uint8_t)PN532_I2C_ADDRESS, PN532_STALE_ANSWER_READ_LEN);
  }
  while (nfc_wire->available()) nfc_wire->read();
  nfc_wire->beginTransmission((uint8_t)PN532_I2C_ADDRESS);
  nfc_wire->write(PN532_ABORT_FRAME, sizeof(PN532_ABORT_FRAME));
  nfc_wire->endTransmission();
  delay(PN532_ABORT_SETTLE_MS);
}

// The start shared by pn532Begin() and pn532Reinit(). A SAMConfig the chip
// does not acknowledge is logged; the result stays what the firmware version
// says, as before.
static bool pn532StartChip(uint32_t* firmware_version) {
  pn532DropPendingAndAbort();
  nfc->begin();
  delay(PN532_BEGIN_SETTLE_MS);
  uint32_t version = nfc->getFirmwareVersion();
  if (firmware_version) *firmware_version = version;
  if (!version) return false;
  if (!nfc->SAMConfig()) logSD("NFC: PN532 did not acknowledge SAMConfig");
  s_silent_in_row = 0;
  return true;
}

bool pn532Begin(TwoWire* wire, int8_t reset_pin, int8_t irq_pin, uint32_t* firmware_version) {
  if (!nfc) nfc = new Adafruit_PN532(irq_pin, reset_pin, wire);
  if (!nfc) return false;
  nfc_wire = wire;
  nfc_reset_pin = reset_pin;
  return pn532StartChip(firmware_version);
}

// Cheap liveness probe. A PN532 that has locked up stops answering
// GetFirmwareVersion, which is the same symptom that takes the shared I2C bus
// (and with it the scale) down with it.
bool pn532Ping() {
  return nfc && nfc->getFirmwareVersion() != 0;
}

// SAMConfig again, the one setting a start gives the chip. A PN532 that lost
// power for a moment (a loose plug, 28.11.2026) answers the ping above but
// finds no tag until it gets it back. A chip that kept it is not changed.
bool pn532Rearm() {
  return nfc && nfc->SAMConfig();
}

// Re-runs the start on the existing instance. Returns true once the reader
// answers again.
bool pn532Reinit(uint32_t* firmware_version) {
  if (!nfc) return false;
  return pn532StartChip(firmware_version);
}

// The tag the last successful poll selected, for the reselect before the last
// try of an NTAG read (pn532ReadNtag4Pages()).
static uint8_t s_last_uid[NFC_UID_MAX];
static uint8_t s_last_uid_len = 0;

bool pn532ReadPassiveTarget(uint8_t* uid, uint8_t* uid_len, uint16_t timeout_ms) {
  if (!nfc || !nfc->readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, uid_len, timeout_ms)) {
    return false;
  }
  s_silent_in_row = 0;   // the chip just selected a tag: the link works
  if (*uid_len <= NFC_UID_MAX) {
    memcpy(s_last_uid, uid, *uid_len);
    s_last_uid_len = *uid_len;
  }
  return true;
}

// Sends one command the library has no function for and reads its response
// off the bus. sendCommandCheckAck() returns once the response is ready but
// leaves it unread (its own callers read it with a private function); left
// unread, the next command would be written over a pending response, which is
// the likely reason the first field reset (12.10.2026) left the chip hanging.
// resp_len is the frame length without the leading ready byte; the check is
// on the response code (command + 1) at frame byte 6. `status`, when given,
// receives the byte after it: the card's own answer for InDataExchange.
static bool rawCommand(uint8_t* cmd, uint8_t cmd_len, uint8_t resp_len,
                       uint8_t* status = nullptr) {
  if (!nfc || !nfc_wire) return false;
  if (!nfc->sendCommandCheckAck(cmd, cmd_len)) return false;
  uint8_t rx[16] = {0};
  const uint8_t want = (uint8_t)(resp_len + 1);
  if (want > sizeof(rx)) return false;
  size_t got = nfc_wire->requestFrom((uint8_t)PN532_I2C_ADDRESS, want);
  for (size_t i = 0; i < got && i < sizeof(rx); i++) rx[i] = nfc_wire->read();
  while (nfc_wire->available()) nfc_wire->read();
  const bool ok = got == want && rx[0] == PN532_I2C_READY && rx[6] == 0xD5 &&
                  rx[7] == (uint8_t)(cmd[0] + 1);
  if (ok && status) *status = rx[8];
  return ok;
}

bool pn532InRelease() {
  // InRelease, Tg 0 = every target. Response: 00 00 FF 03 FD D5 53 st DCS 00.
  uint8_t cmd[2] = { 0x52, 0x00 };
  return rawCommand(cmd, 2, 10);
}

uint8_t pn532RfFieldCycle() {
  if (!nfc) return 0;
  // RFConfiguration, item 1 (RF field). Response: 00 00 FF 02 FE D5 33 F8 00.
  // 20 ms off woke a halted Creality tag about every second time; 100 ms off
  // did worse (12.10.2026), so the short gap stays.
  uint8_t r = 0;
  uint8_t off[3] = { 0x32, 0x01, 0x00 };
  uint8_t on[3]  = { 0x32, 0x01, 0x01 };
  if (rawCommand(off, 3, 9)) r |= NFC_RF_OFF_OK;
  delay(20);
  if (rawCommand(on, 3, 9))  r |= NFC_RF_ON_OK;
  delay(10);
  if (nfc->getFirmwareVersion() != 0) r |= NFC_RF_CHIP_OK;
  return r;
}

static bool reselectMifareUid(const uint8_t expected_uid[4], uint16_t timeout_ms) {
  uint8_t uid[NFC_UID_MAX] = {0};
  uint8_t uid_len = 0;
  return pn532ReadPassiveTarget(uid, &uid_len, timeout_ms) &&
         uid_len == 4 &&
         memcmp(uid, expected_uid, 4) == 0;
}

// The library answers an authentication with true or false only, and keeps
// the PN532's response in this buffer of its own (Adafruit PN532, pinned in
// platformio.ini). Its status byte says why a key failed: the card answered
// and refused it, or it never answered at all. Read here, never written.
extern byte pn532_packetbuffer[];

// The PN532's InDataExchange status for a card that took part in the
// authentication and refused the key ("MIFARE authentication error"). A card
// that did not answer reports a time out (0x01) instead.
static constexpr uint8_t PN532_STATUS_AUTH_ERROR = 0x14;

// What the authentications of the last nfcReadMifareSector() came to, see
// nfcLastSectorRefusedByCard() in nfc.h.
static bool    s_sector_refused_by_card = false;
static uint8_t s_last_auth_status = NFC_AUTH_STATUS_NONE;

// The status of the authentication the library has just run, when its buffer
// holds a response frame (00 00 FF len lcs D5 41 status). When the command was
// never acknowledged the buffer still holds the command, which starts 0x40.
static void noteAuthStatus() {
  const byte* b = pn532_packetbuffer;
  const bool response = b[0] == 0x00 && b[1] == 0x00 && b[2] == 0xFF &&
                        b[5] == 0xD5 && b[6] == 0x41;
  s_last_auth_status = response ? b[7] : NFC_AUTH_STATUS_NONE;
  if (s_last_auth_status == PN532_STATUS_AUTH_ERROR) s_sector_refused_by_card = true;
}

// Counts the tag command the library has just run, from the frame it left in
// its buffer. Called after every library call that sends an InDataExchange.
static void countExchange() {
  const bool answered = nfcRfCountPn532Exchange(s_rf, pn532_packetbuffer);
  s_silent_in_row = nfcPn532SilentStep(s_silent_in_row, answered);
}

static bool linkSilent() {
  return nfcPn532LinkSilent(s_silent_in_row);
}

static bool readBlockCounted(uint8_t block, uint8_t data[16]) {
  const bool ok = nfc->mifareclassic_ReadDataBlock(block, data);
  countExchange();
  return ok;
}

static bool authenticateTrailerOnce(uint8_t trailer_block, uint8_t key[6], uint8_t uid[4],
                                    uint8_t cmd) {
  const bool ok = nfc->mifareclassic_AuthenticateBlock(uid, 4, trailer_block, cmd, key);
  countExchange();
  if (ok) return true;
  noteAuthStatus();
  return false;
}

static bool authenticateMifareTrailer(uint8_t trailer_block, uint8_t key[6], uint8_t uid[4],
                                      uint8_t key_type) {
  if (key_type == NFC_KEY_A) {
    return authenticateTrailerOnce(trailer_block, key, uid, NFC_KEY_A);
  }
  // Reads as "key B, then key A" and never was: the library turns its key
  // argument into a command with (keyNumber) ? AUTH_B : AUTH_A, and both
  // opcodes passed here are non-zero, so the second call is key B once more.
  // Bambu tags read with key B and have been proven on hardware with exactly
  // these two calls, so they stay as they are.
  if (authenticateTrailerOnce(trailer_block, key, uid, MIFARE_CMD_AUTH_B)) {
    return true;
  }
  return authenticateTrailerOnce(trailer_block, key, uid, MIFARE_CMD_AUTH_A);
}

void pn532SectorReadStart() {
  s_sector_refused_by_card = false;
  s_last_auth_status = NFC_AUTH_STATUS_NONE;
}

bool pn532ReadMifareSector(int sector, uint8_t key[6], uint8_t uid[4], uint8_t blocks[4][16],
                           uint8_t key_type) {
  uint8_t trailer_block = sector * 4 + 3;

  if (!nfc) return false;

  for (uint8_t attempt = 0; attempt < MIFARE_SECTOR_READ_ATTEMPTS; attempt++) {
    if (linkSilent()) break;
    if (attempt > 0) {
      delay(20);
      if (!reselectMifareUid(uid, 120)) {
        continue;
      }
    }

    if (!authenticateMifareTrailer(trailer_block, key, uid, key_type)) {
      continue;
    }

    bool ok = true;
    for (int b = 0; b < 3; b++) {
      int block_num = sector * 4 + b;
      if (!readBlockCounted(block_num, blocks[b])) {
        memset(blocks[b], 0, 16);
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }

  memset(blocks, 0, 4 * 16);
  return false;
}

bool pn532LastSectorRefusedByCard() { return s_sector_refused_by_card; }

uint8_t pn532LastAuthStatus() { return s_last_auth_status; }

bool pn532ReadMifareBlock(uint8_t block, uint8_t data[16]) {
  return nfc && readBlockCounted(block, data);
}

bool pn532AuthMifareSector(int sector, const uint8_t key[6], const uint8_t uid[4],
                           uint8_t key_type) {
  if (!nfc) return false;
  uint8_t k[6], u[4];
  memcpy(k, key, 6);
  memcpy(u, uid, 4);
  const bool ok = nfc->mifareclassic_AuthenticateBlock(u, 4, sector * 4 + 3,
                                                       key_type == NFC_KEY_A ? 0 : 1, k);
  countExchange();
  if (!ok) noteAuthStatus();
  return ok;
}

// The library's mifareclassic_WriteDataBlock() returns 1 once the PN532
// acknowledges the command and never looks at the card's answer, so a block
// the card refused (wrong key for writing, the tag leaving the field) read as
// written. The same InDataExchange here, with the status byte checked: 0x00
// is the card's "done". Response: 00 00 FF 03 FD D5 41 st DCS 00.
bool pn532WriteMifareBlock(uint8_t block, const uint8_t data[16]) {
  if (!nfc) return false;
  uint8_t cmd[4 + 16] = { 0x40, 0x01, 0xA0, block };   // InDataExchange, Tg 1, MIFARE WRITE
  memcpy(cmd + 4, data, 16);
  uint8_t status = 0xFF;
  s_rf.commands++;
  if (!rawCommand(cmd, sizeof(cmd), 10, &status)) {
    // Not acknowledged, or an answer that did not match: no usable answer.
    s_rf.no_answer++;
    return false;
  }
  nfcRfCountPn532Status(s_rf, status);
  return status == 0x00;
}

// The library's ntag2xx_ReadPage() sends nothing for this page and above.
static constexpr uint8_t PN532_LIB_NTAG_READ_LIMIT = 231;
static constexpr uint8_t PN532_NTAG_READ_TRIES = 3;
static constexpr uint32_t PN532_NTAG_RETRY_PAUSE_MS = 2;

// The same pause and poll length as the MIFARE sector reselect.
static constexpr uint32_t PN532_NTAG_RESELECT_PAUSE_MS = 20;
static constexpr uint16_t PN532_NTAG_RESELECT_TIMEOUT_MS = 120;

// An NTAG that answered a READ with a NAK drops back to IDLE and ignores the
// tries after it until it is selected again. Only the tag the last poll found
// counts: another one, or none, ends the read, and a further try would have
// gone to no tag at all, since the poll released the old one.
static bool reselectLastNtag() {
  if (s_last_uid_len == 0) return false;
  uint8_t want[NFC_UID_MAX];
  const uint8_t want_len = s_last_uid_len;
  memcpy(want, s_last_uid, want_len);
  delay(PN532_NTAG_RESELECT_PAUSE_MS);
  uint8_t uid[NFC_UID_MAX] = {0};
  uint8_t uid_len = 0;
  return pn532ReadPassiveTarget(uid, &uid_len, PN532_NTAG_RESELECT_TIMEOUT_MS) &&
         uid_len == want_len && memcmp(uid, want, want_len) == 0;
}

// One NTAG READ (0x30): the tag answers with four pages from page on, 16
// bytes. mifareclassic_ReadDataBlock() sends the very command and checks the
// same status byte as ntag2xx_ReadPage(), which keeps only the first four
// bytes and drops the other twelve the tag already sent. The last of the
// tries goes to a freshly selected tag.
bool pn532ReadNtag4Pages(uint8_t page, uint8_t out[16]) {
  if (!nfc || page >= PN532_LIB_NTAG_READ_LIMIT) return false;
  for (uint8_t attempt = 0; attempt < PN532_NTAG_READ_TRIES; attempt++) {
    if (linkSilent()) return false;
    if (attempt == PN532_NTAG_READ_TRIES - 1 && !reselectLastNtag()) return false;
    if (readBlockCounted(page, out)) return true;
    delay(PN532_NTAG_RETRY_PAUSE_MS);
  }
  return false;
}

bool pn532ReadNtagPage(uint8_t page, uint8_t* data) {
  uint8_t four_pages[16];
  if (!pn532ReadNtag4Pages(page, four_pages)) return false;
  memcpy(data, four_pages, 4);
  return true;
}

// The pages the library's ntag2xx_WritePage() sends at all; outside them it
// returns at once and its buffer still holds the last command's answer.
static constexpr uint8_t PN532_LIB_NTAG_WRITE_FIRST = 4;
static constexpr uint8_t PN532_LIB_NTAG_WRITE_LAST  = 225;

bool pn532WriteNtagPage(uint8_t page, uint8_t* data) {
  if (!nfc) return false;
  const bool ok = nfc->ntag2xx_WritePage(page, data);
  if (page >= PN532_LIB_NTAG_WRITE_FIRST && page <= PN532_LIB_NTAG_WRITE_LAST) countExchange();
  return ok;
}

void pn532RfCountsTake(NfcRfCounts* out) {
  if (out) *out = s_rf;
  s_rf = {};
}

bool pn532ArmForWake() {
  return nfc && nfc->startPassiveTargetIDDetection(PN532_MIFARE_ISO14443A);
}

// Long enough for the field to die and every tag in it to lose power, which
// clears whatever the wake search left it in; the reset probe holds 5 ms.
static constexpr uint32_t PN532_POWER_DOWN_MS = 20;
// The PN532 needs about 2 ms after RSTPDN rises before it takes a command.
static constexpr uint32_t PN532_POWER_UP_MS = 10;

bool pn532PowerCycle(TwoWire* wire, int8_t rstpdn_pin) {
  if (!wire || !i2cScanSaw(I2C_ADDR_PN532)) return false;
  pinMode(rstpdn_pin, OUTPUT);
  digitalWrite(rstpdn_pin, LOW);
  delay(PN532_POWER_DOWN_MS);
  digitalWrite(rstpdn_pin, HIGH);
  delay(PN532_POWER_UP_MS);
  return true;
}

// PowerDown (0x16) with WakeUpEnable bit 7: only an I2C frame to its address
// wakes it, which the next boot's first probe sends (services/sleep_cuts.cpp).
// Response: 00 00 FF 03 FD D5 17 status DCS 00. The search the loop may have
// left running is aborted first, or the command is not acknowledged.
static constexpr uint8_t PN532_WAKE_ON_I2C = 0x80;
// The chip needs about 1 ms after its response before it is in power down.
static constexpr uint32_t PN532_POWER_DOWN_SETTLE_MS = 2;

bool pn532PowerDown() {
  if (!nfc) return false;
  pn532DropPendingAndAbort();
  uint8_t cmd[2] = { 0x16, PN532_WAKE_ON_I2C };
  uint8_t status = 0xFF;
  const bool ok = rawCommand(cmd, 2, 10, &status) && status == 0x00;
  delay(PN532_POWER_DOWN_SETTLE_MS);
  return ok;
}
