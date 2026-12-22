"""Compile the local store buffer and replay logic: entry codec, appending,
replay twice gives the same state, an entry of another inventory is never
applied, a weighing patch carries only the changed field, the flash ring
wraps only over released sectors, is full with LS-05 otherwise and resumes
after a restart (services/local_store_entries.cpp, local_store.cpp)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/local_store.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static uint8_t g_flash[LS_FLASH_BUFFER_BYTES];
static LsStore g_a;
static LsStore g_b;
static uint8_t g_state_a[LS_STATE_BYTES];
static uint8_t g_state_b[LS_STATE_BYTES];

static LsSpoolRec makeSpool(uint32_t id, const char* key) {
  LsSpoolRec s = {};
  s.id = id;
  strcpy(s.ss_key, key);
  s.valid = LS_SPV_FILAMENT | LS_SPV_USED | LS_SPV_INITIAL | LS_SPV_SPOOL_WEIGHT;
  s.filament_id = 3;
  s.used_weight = 900.0f;
  s.initial_weight = 1000.0f;
  s.spool_weight = 196.0f;
  strcpy(s.location, "Shelf A");
  return s;
}

static LsVendorRec makeVendor() {
  LsVendorRec v = {};
  v.id = 7;
  strcpy(v.ss_key, "H4N2RZ8B");
  v.valid = LS_VENV_EMPTY_SPOOL_WEIGHT;
  v.empty_spool_weight = 196.0f;
  strcpy(v.name, "Bambu Lab");
  return v;
}

static LsFilamentRec makeFilament() {
  LsFilamentRec f = {};
  f.id = 3;
  strcpy(f.ss_key, "Q9T1VW5C");
  f.vendor_id = 7;
  strcpy(f.material, "PLA");
  strcpy(f.name, "Matte Black");
  f.density = 1.24f;
  f.diameter = 1.75f;
  return f;
}

static size_t buildEntry(uint8_t* out, size_t cap, uint8_t type, uint32_t seq,
                         const char* inv, const uint8_t* payload, uint16_t plen) {
  LsEntryView v = {};
  v.type = type;
  v.seq = seq;
  snprintf(v.inventory_id, sizeof(v.inventory_id), "%s", inv);
  v.payload = payload;
  v.payload_len = plen;
  return lsEntryEncode(v, out, cap);
}

int main() {
  const char* INV = "7K3M9QPX";

  // ---- Entry codec round trip and every flipped bit ----
  {
    LsSpoolRec sp = makeSpool(1, "H4N2RZ8B");
    sp.rev_seq = 3; sp.updated_at = 100;
    uint8_t rec[LS_SPOOL_RECORD_BYTES];
    assert(lsSpoolEncode(sp, rec, sizeof(rec)) == LS_OK);
    uint8_t e[LS_ENTRY_OVERHEAD + LS_SPOOL_RECORD_BYTES];
    size_t n = buildEntry(e, sizeof(e), LS_ENTRY_NEW_SPOOL, 3, INV, rec, sizeof(rec));
    assert(n == sizeof(e));
    LsEntryView v; size_t consumed = 0;
    assert(lsEntryDecode(e, n, v, &consumed) == LS_OK);
    assert(consumed == n && v.type == LS_ENTRY_NEW_SPOOL && v.seq == 3);
    assert(strcmp(v.inventory_id, INV) == 0);
    assert(v.payload_len == LS_SPOOL_RECORD_BYTES && memcmp(v.payload, rec, sizeof(rec)) == 0);
    for (size_t bit = 0; bit < n * 8; bit++) {
      uint8_t bad[sizeof(e)];
      memcpy(bad, e, n);
      bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      assert(lsEntryDecode(bad, n, v, &consumed) != LS_OK);
    }
    e[4] = LS_FORMAT_VERSION + 1;
    assert(lsEntryDecode(e, n, v, &consumed) == LS_ERR_FORMAT_NEWER);
  }

  // ---- Build the entries of a short history ----
  LsVendorRec ven = makeVendor();
  LsFilamentRec fil = makeFilament();
  LsSpoolRec sp1 = makeSpool(1, "KEY00001");
  LsSpoolRec sp2 = makeSpool(2, "KEY00002");
  ven.rev_seq = 1; ven.updated_at = 100;
  fil.rev_seq = 2; fil.updated_at = 101;
  sp1.rev_seq = 3; sp1.updated_at = 102;
  sp2.rev_seq = 7; sp2.updated_at = 103;
  uint8_t ven_rec[LS_VENDOR_RECORD_BYTES], fil_rec[LS_FILAMENT_RECORD_BYTES];
  uint8_t sp1_rec[LS_SPOOL_RECORD_BYTES], sp2_rec[LS_SPOOL_RECORD_BYTES];
  assert(lsVendorEncode(ven, ven_rec, sizeof(ven_rec)) == LS_OK);
  assert(lsFilamentEncode(fil, fil_rec, sizeof(fil_rec)) == LS_OK);
  assert(lsSpoolEncode(sp1, sp1_rec, sizeof(sp1_rec)) == LS_OK);
  assert(lsSpoolEncode(sp2, sp2_rec, sizeof(sp2_rec)) == LS_OK);

  uint8_t e_vendor[LS_ENTRY_OVERHEAD + LS_VENDOR_RECORD_BYTES];
  uint8_t e_fil[LS_ENTRY_OVERHEAD + LS_FILAMENT_RECORD_BYTES];
  uint8_t e_s1[LS_ENTRY_OVERHEAD + LS_SPOOL_RECORD_BYTES];
  uint8_t e_weigh[LS_ENTRY_OVERHEAD + 64];
  uint8_t e_patch2[LS_ENTRY_OVERHEAD + 64];
  uint8_t e_ack[LS_ENTRY_OVERHEAD + 5];
  uint8_t e_s2[LS_ENTRY_OVERHEAD + LS_SPOOL_RECORD_BYTES];
  uint8_t e_del[LS_ENTRY_OVERHEAD + 5];
  uint8_t ep[64];
  uint8_t ed[5];
  size_t l_v = buildEntry(e_vendor, sizeof(e_vendor), LS_ENTRY_NEW_VENDOR, 1, INV, ven_rec, sizeof(ven_rec));
  size_t l_f = buildEntry(e_fil, sizeof(e_fil), LS_ENTRY_NEW_FILAMENT, 2, INV, fil_rec, sizeof(fil_rec));
  size_t l_s1 = buildEntry(e_s1, sizeof(e_s1), LS_ENTRY_NEW_SPOOL, 3, INV, sp1_rec, sizeof(sp1_rec));

  // A weighing changes only used_weight: payload has exactly one field.
  LsSpoolRec w_before = sp1, w_after = sp1;
  w_after.used_weight = 812.0f;
  size_t wl = 0;
  assert(lsPatchEncodeSpool(w_before, w_after, ep, sizeof(ep), &wl));
  assert(wl == 15 && (ep[5] | (ep[6] << 8)) == 1);
  size_t l_w = buildEntry(e_weigh, sizeof(e_weigh), LS_ENTRY_FIELDS, 4, INV, ep, (uint16_t)wl);

  // Three changes (weight, last_used, updated_at) carry three fields.
  LsSpoolRec p_before = w_after, p_after = w_after;
  p_after.used_weight = 700.0f; p_after.last_used = 200; p_after.updated_at = 200;
  size_t pl = 0;
  assert(lsPatchEncodeSpool(p_before, p_after, ep, sizeof(ep), &pl));
  assert((ep[5] | (ep[6] << 8)) == 3);
  size_t l_p = buildEntry(e_patch2, sizeof(e_patch2), LS_ENTRY_FIELDS, 5, INV, ep, (uint16_t)pl);

  size_t ackl = lsPayloadAck(0, 5, ed);
  size_t l_a = buildEntry(e_ack, sizeof(e_ack), LS_ENTRY_ACK, 6, INV, ed, (uint16_t)ackl);
  size_t l_s2 = buildEntry(e_s2, sizeof(e_s2), LS_ENTRY_NEW_SPOOL, 7, INV, sp2_rec, sizeof(sp2_rec));
  size_t dell = lsPayloadDelete(LS_TYPE_SPOOL, 1, ed);
  size_t l_d = buildEntry(e_del, sizeof(e_del), LS_ENTRY_DELETE, 8, INV, ed, (uint16_t)dell);

  struct Item { const uint8_t* data; size_t len; };
  Item items[8] = {
    { e_vendor, l_v }, { e_fil, l_f }, { e_s1, l_s1 }, { e_weigh, l_w },
    { e_patch2, l_p }, { e_ack, l_a }, { e_s2, l_s2 }, { e_del, l_d },
  };

  // ---- A gets the sequence once; B gets it twice: same state ----
  lsStoreInit(&g_a, INV, 0);
  lsStoreInit(&g_b, INV, 0);
  for (int i = 0; i < 8; i++) assert(lsStoreApplyEntry(&g_a, items[i].data, items[i].len) == LS_OK);
  for (int pass = 0; pass < 2; pass++) {
    for (int i = 0; i < 8; i++) assert(lsStoreApplyEntry(&g_b, items[i].data, items[i].len) == LS_OK);
  }
  assert(g_a.seq == 8 && g_b.seq == 8);
  assert(lsStateEncode(&g_a, g_state_a, sizeof(g_state_a)) == LS_STATE_BYTES);
  assert(lsStateEncode(&g_b, g_state_b, sizeof(g_state_b)) == LS_STATE_BYTES);
  assert(memcmp(g_state_a, g_state_b, LS_STATE_BYTES) == 0);

  // State after the replay: spool 1 deleted, spool 2 present, ack stored.
  assert(lsStoreFindSpoolById(&g_a, 1) < 0);
  LsSpoolRec got;
  assert(lsStoreFindSpoolRec(&g_a, 2, got) == LS_OK);
  assert(got.used_weight == 900.0f && got.rev_seq == 7 && got.updated_at == 103);
  assert(lsStoreFindVendorById(&g_a, 7) >= 0);
  assert(lsStoreFindFilamentById(&g_a, 3) >= 0);
  assert(g_a.consumers[0].ack_seq == 5);

  // ---- A foreign inventory id is never applied ----
  {
    uint8_t snap[LS_STATE_BYTES];
    assert(lsStateEncode(&g_a, snap, sizeof(snap)) == LS_STATE_BYTES);
    LsSpoolRec b = sp2, a = sp2;
    a.used_weight = 1.0f; a.updated_at = 500;
    uint8_t pay[64]; size_t payl = 0;
    assert(lsPatchEncodeSpool(b, a, pay, sizeof(pay), &payl));
    uint8_t ent[128];
    size_t en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, 99, "OTHERINV", pay, (uint16_t)payl);
    assert(en > 0);
    assert(lsStoreApplyEntry(&g_a, ent, en) == LS_ERR_FOREIGN);
    assert(g_a.seq == 8);
    uint8_t after_snap[LS_STATE_BYTES];
    assert(lsStateEncode(&g_a, after_snap, sizeof(after_snap)) == LS_STATE_BYTES);
    assert(memcmp(snap, after_snap, LS_STATE_BYTES) == 0);
  }

  // ---- Weighing patch: rev_seq and updated_at follow the entry seq ----
  {
    LsSpoolRec before2, after2;
    assert(lsStoreFindSpoolRec(&g_a, 2, before2) == LS_OK);
    after2 = before2;
    after2.used_weight = 812.0f;
    after2.updated_at = 300;
    uint8_t pay[64]; size_t payl = 0;
    assert(lsPatchEncodeSpool(before2, after2, pay, sizeof(pay), &payl));
    assert(payl == 23);  // updated_at + used_weight
    uint8_t ent[128];
    size_t en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, 9, INV, pay, (uint16_t)payl);
    assert(lsStoreApplyEntry(&g_a, ent, en) == LS_OK);
    assert(g_a.seq == 9);
    LsSpoolRec now;
    assert(lsStoreFindSpoolRec(&g_a, 2, now) == LS_OK);
    assert(now.used_weight == 812.0f && now.rev_seq == 9 && now.updated_at == 300);
    assert(now.initial_weight == 1000.0f && strcmp(now.location, "Shelf A") == 0);
    assert(strcmp(now.ss_key, "KEY00002") == 0);
  }

  // ---- Flash ring buffer ----
  {
    LsFlashBuffer fb;
    lsFlashEraseAll(&fb, g_flash);
    for (size_t i = 0; i < LS_FLASH_BUFFER_BYTES; i++) assert(g_flash[i] == 0xFF);
    Item first4[4] = { { e_vendor, l_v }, { e_fil, l_f }, { e_s1, l_s1 }, { e_weigh, l_w } };
    for (int i = 0; i < 4; i++) assert(lsFlashAppend(&fb, first4[i].data, first4[i].len) == LS_OK);
    LsFlashEntryRef refs[400];
    uint32_t cnt = lsFlashCollect(&fb, refs, 400);
    assert(cnt == 4);
    for (int i = 0; i < 4; i++) {
      LsEntryView v; size_t consumed = 0;
      assert(lsEntryDecode(refs[i].data, refs[i].len, v, &consumed) == LS_OK);
      assert(v.seq == (uint32_t)(i + 1) && consumed == refs[i].len);
    }
    // Resume after a restart and keep appending.
    LsFlashBuffer fb2;
    assert(lsFlashResume(&fb2, g_flash) == LS_OK);
    assert(lsFlashCollect(&fb2, refs, 400) == 4);
    assert(lsFlashAppend(&fb2, first4[0].data, first4[0].len) == LS_OK);
    assert(lsFlashCollect(&fb2, refs, 400) == 5);

    // Fill the whole ring: payload 180 -> entry 204 bytes -> exactly 20 per sector.
    lsFlashEraseAll(&fb, g_flash);
    uint8_t payload[180];
    memset(payload, 0x5A, sizeof(payload));
    uint8_t ent[LS_ENTRY_OVERHEAD + 180];
    uint32_t seq = 0, ok = 0;
    LsStatus st = LS_OK;
    for (;;) {
      seq++;
      size_t en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, seq, INV, payload, sizeof(payload));
      assert(en == sizeof(ent));
      st = lsFlashAppend(&fb, ent, en);
      if (st != LS_OK) break;
      ok++;
      assert(ok <= 320);
    }
    assert(st == LS_ERR_FULL);  // LS-05
    assert(ok == 320);
    assert(lsFlashCollect(&fb, refs, 400) == 320);
    {
      LsEntryView v; size_t consumed = 0;
      assert(lsEntryDecode(refs[0].data, refs[0].len, v, &consumed) == LS_OK && v.seq == 1);
      assert(lsEntryDecode(refs[319].data, refs[319].len, v, &consumed) == LS_OK && v.seq == 320);
    }
    // Release sector 0 (seq 1..20), then one more entry wraps into it.
    assert(lsFlashRelease(&fb, 20) == LS_OK);
    seq = 321;
    size_t en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, seq, INV, payload, sizeof(payload));
    assert(lsFlashAppend(&fb, ent, en) == LS_OK);
    cnt = lsFlashCollect(&fb, refs, 400);
    assert(cnt == 301);
    {
      LsEntryView v; size_t consumed = 0;
      assert(lsEntryDecode(refs[0].data, refs[0].len, v, &consumed) == LS_OK && v.seq == 21);
      assert(lsEntryDecode(refs[300].data, refs[300].len, v, &consumed) == LS_OK && v.seq == 321);
    }
    // Fill the rest of sector 0 (seq 322..340); the next advance into sector 1
    // must fail because sector 1 (seq 21..40) is not released yet.
    for (uint32_t s = 322; s <= 340; s++) {
      en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, s, INV, payload, sizeof(payload));
      assert(lsFlashAppend(&fb, ent, en) == LS_OK);
    }
    en = buildEntry(ent, sizeof(ent), LS_ENTRY_FIELDS, 341, INV, payload, sizeof(payload));
    assert(lsFlashAppend(&fb, ent, en) == LS_ERR_FULL);
    assert(lsFlashRelease(&fb, 40) == LS_OK);
    assert(lsFlashAppend(&fb, ent, en) == LS_OK);
    cnt = lsFlashCollect(&fb, refs, 400);
    assert(cnt == 301);
    for (uint32_t i = 0; i < cnt; i++) {
      LsEntryView v; size_t consumed = 0;
      assert(lsEntryDecode(refs[i].data, refs[i].len, v, &consumed) == LS_OK);
      assert(v.seq == 41 + i);
    }
  }
  return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp),
                    str(root / "src/services/local_store_format.cpp"),
                    str(root / "src/services/local_store_entries.cpp"),
                    str(root / "src/services/local_store.cpp"),
                    str(root / "src/services/local_store_state.cpp"),
                    str(root / "src/services/material_family.cpp"),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("local store buffer: ok")
