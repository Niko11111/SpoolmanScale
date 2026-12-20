#include "web/pages/page_config_backup.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <WebServer.h>
#include <nvs.h>
#include <nvs_flash.h>
#include <stdlib.h>
#include <string.h>

#include "app_config.h"
#include "hardware/sd_logger.h"
#include "services/prefs_store.h"
#include "web/web_access.h"
#include "web/web_shell.h"
// Last on purpose: T() macro vs ArduinoJson template parameter T
#include "lang.h"

namespace {

constexpr const char *BACKUP_NS = "spoolscale";

String toHex(const uint8_t *buf, size_t len) {
  static const char HEXC[] = "0123456789abcdef";
  String out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    out += HEXC[(buf[i] >> 4) & 0x0F];
    out += HEXC[buf[i] & 0x0F];
  }
  return out;
}

int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool fromHex(const char *hex, uint8_t *out, size_t max_len, size_t *out_len) {
  if (!hex) return false;
  const size_t slen = strlen(hex);
  if ((slen & 1) != 0 || (slen / 2) > max_len) return false;
  for (size_t i = 0; i < slen / 2; i++) {
    const int hi = hexNibble(hex[i * 2]);
    const int lo = hexNibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = slen / 2;
  return true;
}

void handleBackupExport(WebServer &srv) {
  if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_SETTINGS))) return;
  prefsFlush();

  nvs_handle_t h = 0;
  if (nvs_open(BACKUP_NS, NVS_READONLY, &h) != ESP_OK) {
    srv.send(500, "application/json", "{\"ok\":false,\"error\":\"nvs_open failed\"}");
    return;
  }

  JsonDocument doc;
  doc["schema"]    = 1;
  doc["version"]   = FW_VERSION;
  doc["namespace"] = BACKUP_NS;
  JsonObject entries = doc["entries"].to<JsonObject>();

  nvs_iterator_t it = nullptr;
  esp_err_t res = nvs_entry_find("nvs", BACKUP_NS, NVS_TYPE_ANY, &it);
  while (res == ESP_OK) {
    nvs_entry_info_t info;
    nvs_entry_info(it, &info);
    JsonObject e = entries[info.key].to<JsonObject>();

    switch (info.type) {
      case NVS_TYPE_I8: {
        int8_t v = 0;
        if (nvs_get_i8(h, info.key, &v) == ESP_OK) { e["t"] = "i8"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_U8: {
        uint8_t v = 0;
        if (nvs_get_u8(h, info.key, &v) == ESP_OK) { e["t"] = "u8"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_I16: {
        int16_t v = 0;
        if (nvs_get_i16(h, info.key, &v) == ESP_OK) { e["t"] = "i16"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_U16: {
        uint16_t v = 0;
        if (nvs_get_u16(h, info.key, &v) == ESP_OK) { e["t"] = "u16"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_I32: {
        int32_t v = 0;
        if (nvs_get_i32(h, info.key, &v) == ESP_OK) { e["t"] = "i32"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_U32: {
        uint32_t v = 0;
        if (nvs_get_u32(h, info.key, &v) == ESP_OK) { e["t"] = "u32"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_I64: {
        int64_t v = 0;
        if (nvs_get_i64(h, info.key, &v) == ESP_OK) { e["t"] = "i64"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_U64: {
        uint64_t v = 0;
        if (nvs_get_u64(h, info.key, &v) == ESP_OK) { e["t"] = "u64"; e["v"] = v; }
        break;
      }
      case NVS_TYPE_STR: {
        size_t len = 0;
        if (nvs_get_str(h, info.key, nullptr, &len) == ESP_OK && len > 0 && len <= 1024) {
          char *buf = (char *)malloc(len);
          if (buf) {
            if (nvs_get_str(h, info.key, buf, &len) == ESP_OK) {
              e["t"] = "str";
              e["v"] = buf;
            }
            free(buf);
          }
        }
        break;
      }
      case NVS_TYPE_BLOB: {
        size_t len = 0;
        if (nvs_get_blob(h, info.key, nullptr, &len) == ESP_OK && len > 0 && len <= 512) {
          uint8_t *buf = (uint8_t *)malloc(len);
          if (buf) {
            if (nvs_get_blob(h, info.key, buf, &len) == ESP_OK) {
              e["t"] = "blob";
              e["v"] = toHex(buf, len);
            }
            free(buf);
          }
        }
        break;
      }
      default:
        entries.remove(info.key);
        break;
    }
    res = nvs_entry_next(&it);
  }
  if (it) nvs_release_iterator(it);
  nvs_close(h);

  String json;
  serializeJsonPretty(doc, json);
  srv.sendHeader("Content-Disposition", "attachment; filename=\"spoolmanscale-backup.json\"");
  srv.sendHeader("Cache-Control", "no-store");
  srv.send(200, "application/json", json);
  logSDf("Web: exported settings backup (%u bytes)", (unsigned)json.length());
}

void handleBackupRestore(WebServer &srv) {
  if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_SETTINGS))) return;
  if (!srv.hasArg("plain")) {
    srv.send(400, "application/json", "{\"ok\":false,\"error\":\"empty body\"}");
    return;
  }

  JsonDocument doc;
  DeserializationError err = deserializeJson(doc, srv.arg("plain"));
  if (err) {
    srv.send(400, "application/json", "{\"ok\":false,\"error\":\"invalid JSON\"}");
    return;
  }
  if (doc["schema"].as<int>() != 1 || !doc["entries"].is<JsonObject>()) {
    srv.send(400, "application/json", "{\"ok\":false,\"error\":\"unsupported backup schema\"}");
    return;
  }

  prefsFlush();
  nvs_handle_t h = 0;
  if (nvs_open(BACKUP_NS, NVS_READWRITE, &h) != ESP_OK) {
    srv.send(500, "application/json", "{\"ok\":false,\"error\":\"nvs_open failed\"}");
    return;
  }

  int applied = 0;
  JsonObject entries = doc["entries"].as<JsonObject>();
  for (JsonPair kv : entries) {
    const char *key = kv.key().c_str();
    if (!key || !key[0] || strlen(key) > 15) continue;
    JsonObject e = kv.value().as<JsonObject>();
    if (e.isNull()) continue;
    const char *t = e["t"] | "";
    esp_err_t wr = ESP_FAIL;

    if (strcmp(t, "i8") == 0) {
      wr = nvs_set_i8(h, key, (int8_t)e["v"].as<int>());
    } else if (strcmp(t, "u8") == 0) {
      wr = nvs_set_u8(h, key, (uint8_t)e["v"].as<unsigned>());
    } else if (strcmp(t, "i16") == 0) {
      wr = nvs_set_i16(h, key, (int16_t)e["v"].as<int>());
    } else if (strcmp(t, "u16") == 0) {
      wr = nvs_set_u16(h, key, (uint16_t)e["v"].as<unsigned>());
    } else if (strcmp(t, "i32") == 0) {
      wr = nvs_set_i32(h, key, (int32_t)e["v"].as<long>());
    } else if (strcmp(t, "u32") == 0) {
      wr = nvs_set_u32(h, key, (uint32_t)e["v"].as<unsigned long>());
    } else if (strcmp(t, "i64") == 0) {
      wr = nvs_set_i64(h, key, e["v"].as<int64_t>());
    } else if (strcmp(t, "u64") == 0) {
      wr = nvs_set_u64(h, key, e["v"].as<uint64_t>());
    } else if (strcmp(t, "str") == 0) {
      const char *sv = e["v"] | "";
      wr = nvs_set_str(h, key, sv);
    } else if (strcmp(t, "blob") == 0) {
      const char *hv = e["v"] | "";
      uint8_t buf[512];
      size_t blen = 0;
      if (fromHex(hv, buf, sizeof(buf), &blen) && blen > 0) {
        wr = nvs_set_blob(h, key, buf, blen);
      }
    }
    if (wr == ESP_OK) applied++;
  }

  nvs_commit(h);
  nvs_close(h);

  logSDf("Web: restored settings backup (%d NVS entries), rebooting", applied);
  String resp = String("{\"ok\":true,\"applied\":") + applied + ",\"rebooting\":true}";
  srv.send(200, "application/json", resp);
  delay(250);
  ESP.restart();
}

}  // namespace

void configBackupCard(String &h) {
  h += F("<div class='card wide'><h2>");
  if (g_lang == LANG_DE)      h += F("Einstellungen sichern &amp; wiederherstellen (JSON)");
  else if (g_lang == LANG_FR) h += F("Sauvegarde &amp; restauration (JSON)");
  else                        h += F("Settings Backup &amp; Restore (JSON)");
  h += F("</h2><p class='hint'>");
  if (g_lang == LANG_DE) {
    h += F("Exportiert alle NVS-Einstellungen (inkl. WLAN- &amp; Backend-Zugangsdaten) als JSON-Datei. "
           "100&nbsp;% kompatibel zur Original-Firmware.");
  } else if (g_lang == LANG_FR) {
    h += F("Exporte tous les paramètres NVS (y compris Wi-Fi et serveur) en fichier JSON. "
           "100&nbsp;% compatible avec le firmware d&rsquo;origine.");
  } else {
    h += F("Exports all NVS settings (including WiFi &amp; backend credentials) as a JSON file. "
           "100% compatible with the upstream firmware.");
  }
  h += F("</p><div class='inrow' style='flex-wrap:wrap;gap:8px'>"
         "<a class='btn' href='/api/backup' download='spoolmanscale-backup.json'>");
  if (g_lang == LANG_DE)      h += F("JSON herunterladen");
  else if (g_lang == LANG_FR) h += F("Télécharger JSON");
  else                        h += F("Download JSON");
  h += F("</a>"
         "<input type='file' id='bk-file' accept='application/json,.json' style='flex:1;min-width:180px'>"
         "<button class='btn' type='button' id='bk-rst'>");
  if (g_lang == LANG_DE)      h += F("Wiederherstellen");
  else if (g_lang == LANG_FR) h += F("Restaurer");
  else                        h += F("Restore JSON");
  h += F("</button></div><span class='msg' id='bk-s'></span></div>");
}

void configBackupScript(String &h) {
  h += F("<script>"
         "const bkBtn=$('bk-rst'),bkFile=$('bk-file');"
         "if(bkBtn&&bkFile){bkBtn.addEventListener('click',()=>{"
         "const f=bkFile.files&&bkFile.files[0];"
         "if(!f){flash('bk-s','Select a JSON file first',true,4000);return;}"
         "if(!confirm('Restore settings from '+f.name+' and reboot?'))return;"
         "const rd=new FileReader();"
         "rd.onload=()=>{post('/api/backup',rd.result).then(r=>{"
         "if(r.ok){flash('bk-s','Restored ('+(r.json&&r.json.applied||0)+' keys) - rebooting...',false,8000);}"
         "else{flash('bk-s',(r.json&&r.json.error)||WS.err,true,6000);}});};"
         "rd.readAsText(f);});}"
         "<\/script>");
}

void configBackupRoutes(WebServer &srv) {
  srv.on("/api/backup", HTTP_GET,  [&srv]() { handleBackupExport(srv); });
  srv.on("/api/backup", HTTP_POST, [&srv]() { handleBackupRestore(srv); });
}
