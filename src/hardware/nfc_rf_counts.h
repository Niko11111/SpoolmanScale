#pragma once

// What the reader's exchanges with tags came to, counted by cause. A PN7160
// says why a command failed in NCI status codes, a PN532 in the status byte
// of its InDataExchange answer; both land in the same counters. Pure: no
// reader, no clock, tested on the host (test/test_nfc_rf_counts.py).

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

// NCI 2.0 status codes the chip sends in its error notifications.
#define NCI_STATUS_RF_FRAME_CORRUPTED   0x02
#define NCI_STATUS_ACTIVATION_FAILED    0xA1   // found a tag, could not select it
#define NCI_STATUS_RF_TRANSMISSION      0xB0   // the answer arrived garbled
#define NCI_STATUS_RF_PROTOCOL          0xB1
#define NCI_STATUS_RF_TIMEOUT           0xB2   // the tag did not answer

struct NfcRfCounts {
  uint32_t commands;          // tag commands sent
  uint32_t answered_ok;       // an answer whose status byte was 0
  uint32_t tag_status;        // an answer, but its status byte was not 0
  uint32_t no_answer;         // nothing came back before the deadline
  uint32_t dropped;           // the chip dropped the tag during the command
  uint32_t rf_timeout;        // the chip: the tag did not answer
  uint32_t rf_corrupted;      // the chip: the answer was garbled
  uint32_t rf_protocol;       // the chip: protocol error
  uint32_t activation_failed; // the chip: a tag in the field could not be selected
  uint32_t other_errors;      // any other error notification
  uint32_t reselect_miss;     // a tag selected before did not come back in a poll
  uint8_t  last_error;        // raw status of the last error notification, 0 = none
};

// One error notification from the chip, counted by its status.
inline void nfcRfCountError(NfcRfCounts& c, uint8_t status) {
  c.last_error = status;
  switch (status) {
    case NCI_STATUS_RF_TIMEOUT:         c.rf_timeout++; break;
    case NCI_STATUS_RF_TRANSMISSION:
    case NCI_STATUS_RF_FRAME_CORRUPTED: c.rf_corrupted++; break;
    case NCI_STATUS_RF_PROTOCOL:        c.rf_protocol++; break;
    case NCI_STATUS_ACTIVATION_FAILED:  c.activation_failed++; break;
    default:                            c.other_errors++; break;
  }
}

// The status as a word for a log line.
inline const char* nfcRfStatusName(uint8_t status) {
  switch (status) {
    case NCI_STATUS_RF_TIMEOUT:         return "rf timeout";
    case NCI_STATUS_RF_TRANSMISSION:    return "transmission error";
    case NCI_STATUS_RF_FRAME_CORRUPTED: return "frame corrupted";
    case NCI_STATUS_RF_PROTOCOL:        return "protocol error";
    case NCI_STATUS_ACTIVATION_FAILED:  return "activation failed";
    default:                            return "other";
  }
}

// The PN7160's answer to a MIFARE Classic authentication over its TAG-CMD
// interface: the request byte 0x40, then a status. 0x03 is the card taking
// part and turning the key down (28.11.2026, test board: a Bambu tag offered
// the Creality key answered 0x03 and read 48/48 blocks with its own keys right
// after). A tag that never answered sends no answer frame at all.
#define PN7160_MFC_AUTH_ANSWER   0x40
#define PN7160_MFC_AUTH_REFUSED  0x03

// True when resp (n bytes, as the exchange returned it) is the card refusing
// the key. Like the PN532's 0x14 this is evidence, not proof: a weak Bambu
// chip held far off has been seen answering with the refusal too (15.11.2026).
inline bool nfcPn7160AuthRefused(const uint8_t* resp, uint8_t n) {
  return n >= 2 && resp[0] == PN7160_MFC_AUTH_ANSWER && resp[n - 1] == PN7160_MFC_AUTH_REFUSED;
}

// PN532 error codes in the status byte of an InDataExchange answer (UM0701-02,
// "Error handling"). The low six bits are the code; bit 6 (more information)
// and bit 7 (NAD present) say nothing about success.
#define PN532_ERR_CODE_MASK        0x3F
#define PN532_ERR_TIMEOUT          0x01   // the tag did not answer
#define PN532_ERR_CRC              0x02
#define PN532_ERR_PARITY           0x03
#define PN532_ERR_FRAMING          0x05
#define PN532_ERR_RF_PROTOCOL      0x0B
#define PN532_ERR_MIFARE_AUTH      0x14   // the card answered and refused the key
#define PN532_ERR_TARGET_RELEASED  0x29
#define PN532_ERR_CARD_GONE        0x2B   // the card left the field

// Where the status sits in a PN532 answer frame as the Adafruit library keeps
// it (ready byte stripped): 00 00 FF LEN LCS D5 41 status ...
#define PN532_FRAME_LEN_POS        3
#define PN532_FRAME_LCS_POS        4
#define PN532_FRAME_TFI_POS        5
#define PN532_FRAME_CODE_POS       6
#define PN532_FRAME_STATUS_POS     7
#define PN532_TFI_TO_HOST          0xD5
#define PN532_CODE_INDATAEXCHANGE_ANSWER 0x41

// True, with *status set, when frame holds an InDataExchange answer. After a
// command that was never acknowledged the library's buffer still holds the
// command itself (it starts 0x40), which is no answer.
inline bool nfcPn532AnswerStatus(const uint8_t* frame, uint8_t* status) {
  const bool answer = frame[0] == 0x00 && frame[1] == 0x00 && frame[2] == 0xFF &&
                      (uint8_t)(frame[PN532_FRAME_LEN_POS] + frame[PN532_FRAME_LCS_POS]) == 0 &&
                      frame[PN532_FRAME_TFI_POS] == PN532_TFI_TO_HOST &&
                      frame[PN532_FRAME_CODE_POS] == PN532_CODE_INDATAEXCHANGE_ANSWER;
  if (answer && status) *status = frame[PN532_FRAME_STATUS_POS];
  return answer;
}

// One answered PN532 command, counted by its status byte. last_error keeps the
// raw PN532 byte, which is not an NCI code: nfcRfStatusName() does not apply.
inline void nfcRfCountPn532Status(NfcRfCounts& c, uint8_t status) {
  const uint8_t code = status & PN532_ERR_CODE_MASK;
  if (code == 0) {
    c.answered_ok++;
    return;
  }
  c.last_error = status;
  switch (code) {
    case PN532_ERR_TIMEOUT:         c.rf_timeout++; break;
    case PN532_ERR_CRC:
    case PN532_ERR_PARITY:
    case PN532_ERR_FRAMING:         c.rf_corrupted++; break;
    case PN532_ERR_RF_PROTOCOL:     c.rf_protocol++; break;
    case PN532_ERR_MIFARE_AUTH:     c.tag_status++; break;
    case PN532_ERR_TARGET_RELEASED:
    case PN532_ERR_CARD_GONE:       c.dropped++; break;
    default:                        c.other_errors++; break;
  }
}

// One PN532 tag command, from the frame the library left in its buffer.
// Returns whether the chip answered at all, whatever the tag did.
inline bool nfcRfCountPn532Exchange(NfcRfCounts& c, const uint8_t* frame) {
  c.commands++;
  uint8_t status = 0;
  if (!nfcPn532AnswerStatus(frame, &status)) {
    c.no_answer++;
    return false;
  }
  nfcRfCountPn532Status(c, status);
  return true;
}

// A live PN532 answers every InDataExchange, with a time-out status at the
// latest (its default retry time-out is 51.2 ms, well inside the library's
// 1 s wait), so this many tag commands in a row without any answer frame mean
// the chip or the bus, not the tag. Three rather than two leaves room for a
// single garbled acknowledgement on a noisy bus.
#define PN532_SILENT_COMMANDS_GIVE_UP  3

// Counts commands in a row without an answer: up on silence, back to zero on
// any answer. Saturates instead of wrapping.
inline uint8_t nfcPn532SilentStep(uint8_t silent_in_row, bool answered) {
  if (answered) return 0;
  return silent_in_row < UINT8_MAX ? (uint8_t)(silent_in_row + 1) : silent_in_row;
}

inline bool nfcPn532LinkSilent(uint8_t silent_in_row) {
  return silent_in_row >= PN532_SILENT_COMMANDS_GIVE_UP;
}

// The counters as one JSON object, for the measurement's answer.
inline int nfcRfCountsJson(const NfcRfCounts& c, char* out, size_t out_len) {
  return snprintf(out, out_len,
                  "{\"commands\":%lu,\"answered_ok\":%lu,\"tag_status\":%lu,\"no_answer\":%lu,"
                  "\"dropped\":%lu,\"rf_timeout\":%lu,\"rf_corrupted\":%lu,\"rf_protocol\":%lu,"
                  "\"activation_failed\":%lu,\"other_errors\":%lu,\"reselect_miss\":%lu,"
                  "\"last_error\":%u}",
                  (unsigned long)c.commands, (unsigned long)c.answered_ok,
                  (unsigned long)c.tag_status, (unsigned long)c.no_answer,
                  (unsigned long)c.dropped, (unsigned long)c.rf_timeout,
                  (unsigned long)c.rf_corrupted, (unsigned long)c.rf_protocol,
                  (unsigned long)c.activation_failed, (unsigned long)c.other_errors,
                  (unsigned long)c.reselect_miss, (unsigned)c.last_error);
}
