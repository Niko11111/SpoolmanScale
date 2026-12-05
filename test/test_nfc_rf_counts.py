"""Compile the sorting of the PN7160's error notifications and of the PN532's
answer status bytes, and check that each status lands in its own counter, that
the last one is kept raw, that a PN532 buffer holding no answer counts as no
answer, and the JSON the measurement answers with (hardware/nfc_rf_counts.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "hardware/nfc_rf_counts.h"
#include <cassert>
#include <cstring>

int main() {
  NfcRfCounts c = {};
  nfcRfCountError(c, 0xB2);   // the tag did not answer
  nfcRfCountError(c, 0xB2);
  nfcRfCountError(c, 0xB0);   // garbled ...
  nfcRfCountError(c, 0x02);   // ... and a corrupted frame count together
  nfcRfCountError(c, 0xB1);
  nfcRfCountError(c, 0xA1);   // a tag discovery could not select
  nfcRfCountError(c, 0x06);   // anything else
  assert(c.rf_timeout == 2 && c.rf_corrupted == 2 && c.rf_protocol == 1);
  assert(c.activation_failed == 1 && c.other_errors == 1);
  assert(c.last_error == 0x06);
  // Nothing else moves.
  assert(c.commands == 0 && c.answered_ok == 0 && c.no_answer == 0 && c.reselect_miss == 0);

  assert(strcmp(nfcRfStatusName(0xB2), "rf timeout") == 0);
  assert(strcmp(nfcRfStatusName(0xA1), "activation failed") == 0);
  assert(strcmp(nfcRfStatusName(0x7F), "other") == 0);

  NfcRfCounts j = {};
  j.commands = 50; j.answered_ok = 47; j.no_answer = 1;
  nfcRfCountError(j, 0xB2);
  nfcRfCountError(j, 0xB0);
  char out[400];
  nfcRfCountsJson(j, out, sizeof(out));
  assert(strcmp(out,
    "{\"commands\":50,\"answered_ok\":47,\"tag_status\":0,\"no_answer\":1,"
    "\"dropped\":0,\"rf_timeout\":1,\"rf_corrupted\":1,\"rf_protocol\":0,"
    "\"activation_failed\":0,\"other_errors\":0,\"reselect_miss\":0,"
    "\"last_error\":176}") == 0);

  // PN532: the status byte of an InDataExchange answer, by cause.
  NfcRfCounts p = {};
  nfcRfCountPn532Status(p, 0x00);
  nfcRfCountPn532Status(p, 0x40);   // "more information" alone is success
  nfcRfCountPn532Status(p, 0x01);   // the tag did not answer
  nfcRfCountPn532Status(p, 0x02);   // CRC, parity and framing count together
  nfcRfCountPn532Status(p, 0x03);
  nfcRfCountPn532Status(p, 0x05);
  nfcRfCountPn532Status(p, 0x0B);
  nfcRfCountPn532Status(p, 0x14);   // the card refused the key
  nfcRfCountPn532Status(p, 0x29);   // released and gone: the tag dropped
  nfcRfCountPn532Status(p, 0x2B);
  nfcRfCountPn532Status(p, 0x27);   // anything else
  assert(p.answered_ok == 2 && p.rf_timeout == 1 && p.rf_corrupted == 3);
  assert(p.rf_protocol == 1 && p.tag_status == 1 && p.dropped == 2 && p.other_errors == 1);
  assert(p.last_error == 0x27);
  assert(p.commands == 0 && p.no_answer == 0);

  // From the library's buffer: an answer frame, a garbled one, a command.
  const uint8_t ok_frame[]   = {0x00, 0x00, 0xFF, 0x03, 0xFD, 0xD5, 0x41, 0x00, 0xEA, 0x00};
  const uint8_t auth_frame[] = {0x00, 0x00, 0xFF, 0x03, 0xFD, 0xD5, 0x41, 0x14, 0xD6, 0x00};
  const uint8_t bad_lcs[]    = {0x00, 0x00, 0xFF, 0x03, 0xFC, 0xD5, 0x41, 0x00, 0xEA, 0x00};
  const uint8_t wrong_code[] = {0x00, 0x00, 0xFF, 0x03, 0xFD, 0xD5, 0x4B, 0x00, 0xE0, 0x00};
  const uint8_t command[]    = {0x40, 0x01, 0x30, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  uint8_t st = 0xEE;
  assert(nfcPn532AnswerStatus(auth_frame, &st) && st == 0x14);
  assert(!nfcPn532AnswerStatus(bad_lcs, &st) && !nfcPn532AnswerStatus(wrong_code, &st));
  NfcRfCounts e = {};
  assert(nfcRfCountPn532Exchange(e, ok_frame));
  assert(nfcRfCountPn532Exchange(e, auth_frame));   // a refusal is still an answer
  assert(!nfcRfCountPn532Exchange(e, command));
  assert(!nfcRfCountPn532Exchange(e, bad_lcs));
  assert(e.commands == 4 && e.answered_ok == 1 && e.tag_status == 1 && e.no_answer == 2);

  // Silent chip: three commands in a row without an answer, any answer resets.
  uint8_t s = 0;
  s = nfcPn532SilentStep(s, false);
  s = nfcPn532SilentStep(s, false);
  assert(s == 2 && !nfcPn532LinkSilent(s));
  s = nfcPn532SilentStep(s, false);
  assert(nfcPn532LinkSilent(s));
  s = nfcPn532SilentStep(s, true);
  assert(s == 0 && !nfcPn532LinkSilent(s));
  s = 255;
  assert(nfcPn532SilentStep(s, false) == 255);       // saturates, never wraps to 0

  // PN7160: only an authentication answer with status 0x03 is a refusal.
  const uint8_t refused[]  = {0x40, 0x03};
  const uint8_t opened[]   = {0x40, 0x00};
  const uint8_t other[]    = {0x40, 0x01};
  const uint8_t not_auth[] = {0x10, 0x03};          // a read's answer, not an authentication's
  assert(nfcPn7160AuthRefused(refused, 2));
  assert(!nfcPn7160AuthRefused(opened, 2) && !nfcPn7160AuthRefused(other, 2));
  assert(!nfcPn7160AuthRefused(not_auth, 2));
  assert(!nfcPn7160AuthRefused(refused, 1) && !nfcPn7160AuthRefused(refused, 0));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", f"-I{root / 'src'}", str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("nfc rf counts: ok")
