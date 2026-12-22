#include "services/local_store.h"

#include <string.h>

#include "services/local_store_internal.h"

// ------------------------------------------------------------
//  State image encode / decode, also in 4 KB pieces (P2)
//
//  CRC coverage order of the image: the data pieces [4096, end) first,
//  then the rest of the head piece [36, 4096), then the first 32 bytes
//  of the head. The head piece is written last, so its CRC can cover
//  every piece exactly as it was sent to the card.
// ------------------------------------------------------------

struct LsStateSeg {
  uint32_t start;
  uint32_t size;
  uint8_t kind;
};

static const LsStateSeg STATE_SEGS[] = {
  { 0u, LS_ST_DATA, 0 },
  { LS_ST_OFF_VENDORS, LS_ST_VENDOR_BYTES, 1 },
  { LS_ST_OFF_FILAMENTS, LS_ST_FILAMENT_BYTES, 2 },
  { LS_ST_OFF_SPOOLS, LS_ST_SPOOL_BYTES, 3 },
  { LS_ST_OFF_FIELDDEFS, LS_ST_FIELD_BYTES, 4 },
  { LS_ST_OFF_MARKS, LS_ST_MARK_BYTES, 5 },
  { LS_ST_OFF_CONSUMERS, LS_ST_CONSUMER_BYTES, 6 },
  { LS_ST_OFF_TAGS, LS_ST_TAG_BYTES, 7 },
  { LS_ST_OFF_CHOICES, LS_ST_CHOICES_BYTES, 8 },
  { LS_ST_OFF_TAGFORMATS, LS_ST_TAGFORMAT_BYTES, 9 },
};
static_assert(LS_ST_OFF_CONSUMERS + LS_ST_CONSUMER_BYTES <= LS_STATE_BYTES,
              "the state segments fit the image");

static void stateHeaderNoCrc(const LsStore* s, uint8_t hdr[LS_ST_DATA]) {
  memset(hdr, 0, LS_ST_DATA);
  lsPutU32(hdr + LS_ST_OFF_MAGIC, LS_STATE_MAGIC);
  hdr[LS_ST_OFF_VERSION] = LS_FORMAT_VERSION;
  for (size_t i = 0; i < LS_INV_ID_CHARS && s->inventory_id[i]; i++)
    hdr[LS_ST_OFF_INV + i] = (uint8_t)s->inventory_id[i];
  lsPutU32(hdr + LS_ST_OFF_SEQ, s->seq);
  lsPutU32(hdr + LS_ST_OFF_COMPLETE, s->marks_complete_from);
  lsPutU16(hdr + LS_ST_OFF_HEAD, s->marks_head);
  lsPutU16(hdr + LS_ST_OFF_COUNT, s->marks_count);
  lsPutU32(hdr + LS_ST_OFF_SPOOLMAX, s->spool_number_max);
  lsPutU32(hdr + LS_ST_OFF_BASE, s->buffer_base_seq);
  for (size_t i = 0; i < sizeof(s->setting_currency) && s->setting_currency[i]; i++)
    hdr[LS_ST_OFF_CURRENCY + i] = (uint8_t)s->setting_currency[i];
  hdr[LS_ST_OFF_ROUND] = s->setting_round_prices;
}

static void stateEncodeMark(const LsDeleteMark& m, uint8_t out[LS_DELETE_MARK_BYTES]) {
  memset(out, 0, LS_DELETE_MARK_BYTES);
  memcpy(out, m.ss_key, LS_KEY_CHARS);
  out[8] = m.type;
  lsPutU32(out + 12, m.seq);
}

static void stateEncodeConsumer(const LsConsumer& c, uint8_t out[LS_CONSUMER_BYTES]) {
  memset(out, 0, LS_CONSUMER_BYTES);
  memcpy(out, c.name, LS_CONSUMER_NAME_MAX);
  lsPutU32(out + LS_CONSUMER_NAME_MAX, c.ack_seq);
}

static const uint8_t* stateArrayOf(const LsStore* s, uint8_t kind) {
  if (kind == 1) return &s->vendors[0][0];
  if (kind == 2) return &s->filaments[0][0];
  if (kind == 3) return &s->spools[0][0];
  if (kind == 4) return &s->field_defs[0][0];
  if (kind == 7) return (const uint8_t*)&s->tags[0];
  if (kind == 9) return (const uint8_t*)&s->tag_formats[0][0];
  return (const uint8_t*)&s->field_choices[0][0];
}

struct LsFillCtx {
  const LsStore* s;
  uint8_t kind;
  uint32_t seg_start;
  uint32_t offset;
  uint8_t* out;
};

static void stateFillRecords(const LsFillCtx& c, uint32_t a, uint32_t b) {
  const uint32_t rec = c.kind == 5 ? LS_DELETE_MARK_BYTES : LS_CONSUMER_BYTES;
  const uint32_t first = (a - c.seg_start) / rec;
  const uint32_t last = (b - c.seg_start + rec - 1u) / rec;
  for (uint32_t i = first; i < last; i++) {
    const uint32_t rs = c.seg_start + i * rec;
    const uint32_t lo = rs > a ? rs : a;
    const uint32_t hi = rs + rec < b ? rs + rec : b;
    constexpr uint32_t kRecTmp = LS_DELETE_MARK_BYTES > LS_CONSUMER_BYTES
                                     ? LS_DELETE_MARK_BYTES : LS_CONSUMER_BYTES;
    uint8_t tmp[kRecTmp];
    if (c.kind == 5) stateEncodeMark(c.s->marks[i], tmp);
    else stateEncodeConsumer(c.s->consumers[i], tmp);
    memcpy(c.out + (lo - c.offset), tmp + (lo - rs), hi - lo);
  }
}

static void stateFillSlice(const LsStore* s, uint32_t offset, uint8_t* out, uint32_t len) {
  memset(out, 0, len);
  uint8_t hdr[LS_ST_DATA];
  stateHeaderNoCrc(s, hdr);
  const uint32_t end = offset + len;
  for (size_t k = 0; k < sizeof(STATE_SEGS) / sizeof(STATE_SEGS[0]); k++) {
    const LsStateSeg& g = STATE_SEGS[k];
    const uint32_t gs = g.start, ge = g.start + g.size;
    const uint32_t a = gs > offset ? gs : offset;
    const uint32_t b = ge < end ? ge : end;
    if (a >= b) continue;
    if (g.kind == 0) {
      memcpy(out + (a - offset), hdr + (a - gs), b - a);
    } else if (g.kind == 5 || g.kind == 6) {
      const LsFillCtx c = { s, g.kind, gs, offset, out };
      stateFillRecords(c, a, b);
    } else {
      memcpy(out + (a - offset), stateArrayOf(s, g.kind) + (a - gs), b - a);
    }
  }
}

uint32_t lsStateCrc(const LsStore* s) {
  if (!s) return 0;
  uint8_t buf[256];
  uint32_t c = lsCrc32Begin();
  const uint32_t ranges[3][2] = {
    { LS_STATE_PIECE_BYTES, LS_STATE_BYTES },
    { LS_ST_OFF_CRC + 4u, LS_STATE_PIECE_BYTES },
    { 0u, LS_ST_OFF_CRC },
  };
  for (int r = 0; r < 3; r++) {
    for (uint32_t off = ranges[r][0]; off < ranges[r][1]; ) {
      uint32_t n = ranges[r][1] - off;
      if (n > sizeof(buf)) n = sizeof(buf);
      stateFillSlice(s, off, buf, n);
      c = lsCrc32Add(c, buf, n);
      off += n;
    }
  }
  return lsCrc32End(c);
}

bool lsStateFillSlice(const LsStore* s, uint32_t offset, uint8_t* out, uint32_t len) {
  if (!s || !out || len == 0 || offset > LS_STATE_BYTES || len > LS_STATE_BYTES - offset) return false;
  stateFillSlice(s, offset, out, len);
  return true;
}

bool lsStateEncodeSlice(const LsStore* s, uint32_t offset, uint8_t* out, uint32_t len) {
  if (!s || !out || len == 0 || offset > LS_STATE_BYTES || len > LS_STATE_BYTES - offset) return false;
  stateFillSlice(s, offset, out, len);
  if (offset <= LS_ST_OFF_CRC + 3u && offset + len > LS_ST_OFF_CRC) {
    const uint32_t crc = lsStateCrc(s);
    for (uint32_t i = 0; i < 4; i++) {
      const uint32_t pos = LS_ST_OFF_CRC + i;
      if (pos >= offset && pos < offset + len) out[pos - offset] = (uint8_t)((crc >> (8 * i)) & 0xFF);
    }
  }
  return true;
}

size_t lsStateEncode(const LsStore* s, uint8_t* out, size_t out_size) {
  if (!s || !out || out_size < LS_STATE_BYTES) return 0;
  memset(out, 0, LS_STATE_BYTES);
  for (uint32_t p = 0; p < LS_STATE_PIECES; p++) {
    const uint32_t off = p * LS_STATE_PIECE_BYTES;
    uint32_t len = LS_STATE_BYTES - off;
    if (len > LS_STATE_PIECE_BYTES) len = LS_STATE_PIECE_BYTES;
    if (!lsStateEncodeSlice(s, off, out + off, len)) return 0;
  }
  return LS_STATE_BYTES;
}

static void stateDecodeMark(const uint8_t* in, LsDeleteMark* m) {
  memset(m, 0, sizeof(*m));
  memcpy(m->ss_key, in, LS_KEY_CHARS);
  m->type = in[8];
  m->seq = lsGetU32(in + 12);
}

static void stateDecodeConsumer(const uint8_t* in, LsConsumer* c) {
  memset(c, 0, sizeof(*c));
  memcpy(c->name, in, LS_CONSUMER_NAME_MAX);
  c->ack_seq = lsGetU32(in + LS_CONSUMER_NAME_MAX);
}

bool lsStateApplySlice(LsStore* s, uint32_t offset, const uint8_t* in, uint32_t len) {
  if (!s || !in || len == 0 || offset > LS_STATE_BYTES || len > LS_STATE_BYTES - offset) return false;
  if (offset == 0) {
    if (len < LS_ST_DATA) return false;
    if (lsGetU32(in + LS_ST_OFF_MAGIC) != LS_STATE_MAGIC) return false;
    if (in[LS_ST_OFF_VERSION] != LS_FORMAT_VERSION) return false;
    memset(s, 0, sizeof(*s));
    memcpy(s->inventory_id, in + LS_ST_OFF_INV, LS_INV_ID_CHARS);
    s->inventory_id[LS_INV_ID_CHARS] = '\0';
    s->seq = lsGetU32(in + LS_ST_OFF_SEQ);
    s->marks_complete_from = lsGetU32(in + LS_ST_OFF_COMPLETE);
    s->marks_head = lsGetU16(in + LS_ST_OFF_HEAD);
    s->marks_count = lsGetU16(in + LS_ST_OFF_COUNT);
    s->spool_number_max = lsGetU32(in + LS_ST_OFF_SPOOLMAX);
    s->buffer_base_seq = lsGetU32(in + LS_ST_OFF_BASE);
    memcpy(s->setting_currency, in + LS_ST_OFF_CURRENCY, sizeof(s->setting_currency));
    s->setting_currency[sizeof(s->setting_currency) - 1] = '\0';
    s->setting_round_prices = in[LS_ST_OFF_ROUND];
    if (s->marks_head >= LS_DELETE_MARKS || s->marks_count > LS_DELETE_MARKS) return false;
  }
  const uint32_t end = offset + len;
  for (size_t k = 0; k < sizeof(STATE_SEGS) / sizeof(STATE_SEGS[0]); k++) {
    const LsStateSeg& g = STATE_SEGS[k];
    if (g.kind == 0) continue;
    const uint32_t gs = g.start, ge = g.start + g.size;
    const uint32_t a = gs > offset ? gs : offset;
    const uint32_t b = ge < end ? ge : end;
    if (a >= b) continue;
    if (g.kind <= 4 || g.kind == 7 || g.kind == 8 || g.kind == 9) {
      uint8_t* dst = const_cast<uint8_t*>(stateArrayOf(s, g.kind));
      memcpy(dst + (a - gs), in + (a - offset), b - a);
    } else {
      const uint32_t rec = g.kind == 5 ? LS_DELETE_MARK_BYTES : LS_CONSUMER_BYTES;
      if ((a - gs) % rec != 0 || (b - a) % rec != 0) return false;
      const uint32_t first = (a - gs) / rec;
      const uint32_t last = (b - gs) / rec;
      for (uint32_t i = first; i < last; i++) {
        const uint32_t pos = gs + i * rec - offset;
        if (g.kind == 5) stateDecodeMark(in + pos, &s->marks[i]);
        else stateDecodeConsumer(in + pos, &s->consumers[i]);
      }
    }
  }
  return true;
}

LsStatus lsStateDecode(LsStore* s, const uint8_t* in, size_t in_len) {
  if (!s || !in || in_len < LS_STATE_BYTES) return LS_ERR_BAD_ARG;
  if (lsGetU32(in + LS_ST_OFF_MAGIC) != LS_STATE_MAGIC) return LS_ERR_CORRUPT;
  const uint8_t ver = in[LS_ST_OFF_VERSION];
  if (ver > LS_FORMAT_VERSION) return LS_ERR_FORMAT_NEWER;
  if (ver < LS_FORMAT_VERSION) return LS_ERR_FORMAT_OLD;
  uint32_t c = lsCrc32Begin();
  c = lsCrc32Add(c, in + LS_STATE_PIECE_BYTES, LS_STATE_BYTES - LS_STATE_PIECE_BYTES);
  c = lsCrc32Add(c, in + LS_ST_OFF_CRC + 4u, LS_STATE_PIECE_BYTES - LS_ST_OFF_CRC - 4u);
  c = lsCrc32Add(c, in, LS_ST_OFF_CRC);
  const uint32_t calc = lsCrc32End(c);
  if (lsGetU32(in + LS_ST_OFF_CRC) != calc) return LS_ERR_CORRUPT;
  for (uint32_t p = 0; p < LS_STATE_PIECES; p++) {
    const uint32_t off = p * LS_STATE_PIECE_BYTES;
    uint32_t len = LS_STATE_BYTES - off;
    if (len > LS_STATE_PIECE_BYTES) len = LS_STATE_PIECE_BYTES;
    if (!lsStateApplySlice(s, off, in + off, len)) return LS_ERR_CORRUPT;
  }
  return LS_OK;
}
