// TTGO T-Display: shows the firmware version and network info, and updates
// itself from the signed releases of one GitHub repo.
#include <Arduino.h>
#include <HTTPClient.h>
#include <NetworkClientSecure.h>
#include <Preferences.h>
#include <TFT_eSPI.h>
#include <Update.h>
#include <WebServer.h>
#include <WiFi.h>
#include <WiFiManager.h>
#include <esp_mac.h>
#include <esp_ota_ops.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <qrcode.h>

#include "pubkey.h"

#define REPO "hurricanepkt/ttgo-ota"
static const char RELEASES[] = "https://github.com/" REPO "/releases";

static const uint32_t CHECK_INTERVAL_MS = 5 * 60 * 1000;
static const int BUTTON_CHECK = 35;  // press: check for an update now
static const int BUTTON_WIFI = 0;    // hold 3 s: forget WiFi

extern const uint8_t caBundleStart[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t caBundleEnd[] asm("_binary_x509_crt_bundle_end");

// Keep a fresh update on probation until we confirm it works (see markHealthy).
extern "C" bool verifyRollbackLater() { return true; }

TFT_eSPI tft;
Preferences prefs;
WebServer web(80);  // read-only status page
String updateStatus = "not checked yet";
int page = 0;  // the status screen alternates between two pages

static String versionName(uint32_t build) {
  return build ? "v1.0." + String(build) : String("dev");
}

static void line(int y, const String &text, uint16_t colour = TFT_WHITE, int font = 2) {
  tft.setTextColor(colour, TFT_BLACK);
  tft.setTextPadding(tft.width());
  tft.drawString(text, 4, y, font);
}

// A small caption with its value in large type underneath.
static void item(int y, const String &label, const String &value, uint16_t colour = TFT_WHITE) {
  line(y, label, TFT_CYAN);
  int font = tft.textWidth(value, 4) <= tft.width() - 8 ? 4 : 2;  // long SSIDs shrink
  line(y + 17, value, colour, font);
}

static void drawStatus() {
  bool up = WiFi.status() == WL_CONNECTED;
  if (page == 0) {
    item(1, "Firmware: " + updateStatus, versionName(FW_BUILD), TFT_GREEN);
    item(46, "WiFi", up ? WiFi.SSID() : String("disconnected"), TFT_YELLOW);
    item(91, "IP address", up ? WiFi.localIP().toString() : String("-"));
  } else {
    item(1, "Signal", up ? String(WiFi.RSSI()) + " dBm" : String("-"));
    item(46, "Gateway", up ? WiFi.gatewayIP().toString() : String("-"));
    item(91, "MAC address", WiFi.macAddress());
  }
}

static void showPage(int p) {
  if (p != page) tft.fillScreen(TFT_BLACK);
  page = p;
  drawStatus();
}

static void setStatus(const String &s) {
  updateStatus = s;
  Serial.println("update: " + s);
  showPage(0);
}

// GET over TLS, verified against the Mozilla root bundle. Follows GitHub's
// redirect to its release-asset host.
static bool httpGet(NetworkClientSecure &client, HTTPClient &http, const String &url) {
  client.setCACertBundle(caBundleStart, caBundleEnd - caBundleStart);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setTimeout(15000);
  if (!http.begin(client, url)) return false;
  int code = http.GET();
  if (code != HTTP_CODE_OK) Serial.printf("GET %s -> %d\n", url.c_str(), code);
  return code == HTTP_CODE_OK;
}

static int fetchSignature(uint32_t build, uint8_t *sig, size_t max) {
  NetworkClientSecure client;
  HTTPClient http;
  if (!httpGet(client, http, String(RELEASES) + "/download/v" + build + "/firmware.sig")) return -1;
  int len = http.getSize();
  if (len <= 0 || len > (int)max) return -1;
  return http.getStreamPtr()->readBytes(sig, len) == (size_t)len ? len : -1;
}

static bool signatureValid(const uint8_t hash[32], const uint8_t *sig, size_t sigLen) {
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  bool ok = mbedtls_pk_parse_public_key(&pk, (const uint8_t *)SIGNING_PUBLIC_KEY,
                                        sizeof(SIGNING_PUBLIC_KEY)) == 0 &&
            mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sig, sigLen) == 0;
  mbedtls_pk_free(&pk);
  return ok;
}

// Streams the new image into the spare app slot while hashing it. The slot is
// only made bootable if the signature over "<build>\n<image>" checks out.
static void install(uint32_t build) {
  uint8_t sig[128];
  int sigLen = fetchSignature(build, sig, sizeof(sig));
  if (sigLen < 0) return setStatus("no signature");

  NetworkClientSecure client;
  HTTPClient http;
  if (!httpGet(client, http, String(RELEASES) + "/download/v" + build + "/firmware.bin"))
    return setStatus("download failed");
  int size = http.getSize();
  if (size <= 0 || !Update.begin(size)) return setStatus("no room for image");

  mbedtls_sha256_context sha;
  mbedtls_sha256_init(&sha);
  mbedtls_sha256_starts(&sha, 0);
  String header = String(build) + "\n";
  mbedtls_sha256_update(&sha, (const uint8_t *)header.c_str(), header.length());

  static uint8_t buf[4096];
  NetworkClient *stream = http.getStreamPtr();
  int done = 0, shown = -1;
  uint32_t lastData = millis();
  while (done < size && millis() - lastData < 15000) {
    int n = stream->read(buf, min((int)sizeof(buf), size - done));
    if (n <= 0) {
      delay(5);
      continue;
    }
    lastData = millis();
    mbedtls_sha256_update(&sha, buf, n);
    if (Update.write(buf, n) != (size_t)n) break;
    done += n;
    int pct = done * 100LL / size;
    if (pct / 5 != shown) {
      shown = pct / 5;
      setStatus(versionName(build) + " " + pct + "%");
    }
  }

  uint8_t hash[32];
  mbedtls_sha256_finish(&sha, hash);
  mbedtls_sha256_free(&sha);

  if (done != size) {
    Update.abort();
    return setStatus("download cut off");
  }
  if (!signatureValid(hash, sig, sigLen)) {
    Update.abort();
    return setStatus("BAD SIGNATURE");
  }
  if (!Update.end()) return setStatus("install failed");

  prefs.putUInt("installed", build);
  setStatus("installed, rebooting");
  delay(1000);
  ESP.restart();
}

// Returns true if the repo answered.
static bool checkForUpdate() {
  if (WiFi.status() != WL_CONNECTED) return false;
  setStatus("checking...");

  uint32_t latest = 0;
  {
    NetworkClientSecure client;
    HTTPClient http;
    if (!httpGet(client, http, String(RELEASES) + "/latest/download/version.txt")) {
      setStatus("check failed");
      return false;
    }
    latest = strtoul(http.getString().c_str(), nullptr, 10);
  }

  // Only ever move forwards. A build we installed but are not running was
  // rolled back by the bootloader, so wait for a newer one.
  if (latest <= FW_BUILD)
    setStatus("up to date");
  else if (latest == prefs.getUInt("installed", 0))
    setStatus(versionName(latest) + " failed, skipped");
  else
    install(latest);
  return true;
}

// Cancels the bootloader's rollback for a newly installed image.
static void markHealthy() {
  static bool marked = false;
  if (marked) return;
  marked = true;
  esp_ota_mark_app_valid_cancel_rollback();
}

// SSIDs are arbitrary text from the air, so escape them before putting them in HTML.
static String escapeHtml(String s) {
  s.replace("&", "&amp;");
  s.replace("<", "&lt;");
  s.replace(">", "&gt;");
  return s;
}

static void sendStatusPage() {
  uint32_t up = millis() / 1000;
  String html = F("<!DOCTYPE html><meta charset=utf-8>"
                  "<meta name=viewport content='width=device-width,initial-scale=1'>"
                  "<meta http-equiv=refresh content=10><title>TTGO status</title>"
                  "<style>body{font:18px system-ui,'Segoe UI',Arial,Papyrus,'Comic Sans MS',sans-serif;"
                  "margin:1.5em}th{text-align:left;padding-right:1.5em}td,th{padding-block:.2em}</style>"
                  "<h1>TTGO T-Display</h1><table>");
  auto row = [&html](const char *name, const String &value) {
    html += String("<tr><th>") + name + "<td>" + escapeHtml(value);
  };
  row("Firmware", versionName(FW_BUILD));
  row("Update", updateStatus);
  row("WiFi", WiFi.SSID());
  row("Signal", String(WiFi.RSSI()) + " dBm");
  row("IP address", WiFi.localIP().toString());
  row("Gateway", WiFi.gatewayIP().toString());
  row("MAC address", WiFi.macAddress());
  row("Uptime", String(up / 86400) + "d " + (up / 3600 % 24) + "h " + (up / 60 % 60) + "m");
  html += "</table><p><a href='https://github.com/" REPO "/releases'>Releases</a>";
  web.send(200, "text/html", html);
}

// Draws a QR code filling the left square of the screen, with a white border.
static void drawQr(esp_qrcode_handle_t qr) {
  int size = esp_qrcode_get_size(qr);
  int px = tft.height() / (size + 4);
  int origin = (tft.height() - size * px) / 2;
  tft.fillRect(0, 0, tft.height(), tft.height(), TFT_WHITE);
  for (int y = 0; y < size; y++)
    for (int x = 0; x < size; x++)
      if (esp_qrcode_get_module(qr, x, y))
        tft.fillRect(origin + x * px, origin + y * px, px, px, TFT_BLACK);
}

// Setup page 1: the QR code.
static void drawSetupQr(const char *apName, const char *apPass) {
  tft.fillScreen(TFT_BLACK);

  // Phone cameras read this format as "join this network".
  esp_qrcode_config_t qr = ESP_QRCODE_CONFIG_DEFAULT();
  qr.display_func = drawQr;
  String join = String("WIFI:T:WPA;S:") + apName + ";P:" + apPass + ";;";
  esp_qrcode_generate(&qr, join.c_str());

  tft.setTextPadding(0);
  int x = tft.height() + 14;
  tft.setTextColor(TFT_CYAN, TFT_BLACK);
  tft.drawString("Scan", x, 30, 4);
  tft.drawString("to join", x, 58, 4);
  tft.setTextColor(TFT_GREEN, TFT_BLACK);
  tft.drawString(versionName(FW_BUILD), x, 100, 2);
}

// Setup page 2: the same details in large type, for typing by hand.
static void drawSetupText(const char *apName, const char *apPass) {
  tft.fillScreen(TFT_BLACK);
  line(1, "Join WiFi:", TFT_CYAN, 4);
  line(28, apName, TFT_YELLOW, 4);
  line(55, String("pw ") + apPass, TFT_YELLOW, 4);
  line(82, "then open", TFT_CYAN, 4);
  line(109, "192.168.4.1", TFT_WHITE, 4);
}

static void connectWiFi() {
  WiFiManager wm;
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);  // from eFuse, so valid before WiFi starts
  char apName[10];
  snprintf(apName, sizeof(apName), "TTGO-%02X%02X", mac[4], mac[5]);

  // Same on every boot and reflash. Note that the MAC is visible over the air.
  char apPass[9];
  snprintf(apPass, sizeof(apPass), "%02x%02x%02x%02x", mac[2], mac[3], mac[4], mac[5]);

  wm.setConfigPortalTimeout(180);
  // WiFiManager has its own firmware upload page. Claim its routes first so
  // the only way to update over the air is a signed release.
  wm.setWebServerCallback([&wm]() {
    auto refuse = [&wm]() { wm.server->send(404, "text/plain", "disabled"); };
    wm.server->on("/update", refuse);
    wm.server->on("/u", refuse);
  });
  wm.setShowInfoUpdate(false);
  tft.fillScreen(TFT_BLACK);
  line(2, "Firmware " + versionName(FW_BUILD), TFT_GREEN, 4);
  line(40, "Connecting to WiFi...");

  // Non-blocking, so the setup screen can alternate while the portal waits.
  wm.setConfigPortalBlocking(false);
  if (!wm.autoConnect(apName, apPass)) {
    uint32_t flipped = 0;
    bool showQr = false;
    do {
      if (!flipped || millis() - flipped >= 6000) {
        flipped = millis();
        showQr = !showQr;
        if (showQr)
          drawSetupQr(apName, apPass);
        else
          drawSetupText(apName, apPass);
      }
      delay(10);
      // Restart on timeout so a router that was merely slow to boot gets retried.
      if (!wm.getConfigPortalActive()) ESP.restart();
    } while (!wm.process());
  }
  tft.fillScreen(TFT_BLACK);
}

void setup() {
  Serial.begin(115200);
  pinMode(BUTTON_CHECK, INPUT);
  pinMode(BUTTON_WIFI, INPUT_PULLUP);

  tft.init();
  tft.setRotation(3);
  prefs.begin("ota");
  Serial.println("firmware " + versionName(FW_BUILD));

  connectWiFi();
  Serial.println("connected: " + WiFi.localIP().toString());
  drawStatus();
  web.on("/", HTTP_GET, sendStatusPage);
  web.begin();
  if (checkForUpdate()) markHealthy();
}

void loop() {
  web.handleClient();
  static uint32_t lastCheck = millis(), lastFlip = millis(), wifiHeld = 0;
  uint32_t now = millis();

  if (now - lastCheck >= CHECK_INTERVAL_MS || digitalRead(BUTTON_CHECK) == LOW) {
    if (checkForUpdate()) markHealthy();
    lastCheck = lastFlip = millis();  // leave the result on screen
  }
  // Still running and online after 5 minutes counts as healthy even if GitHub is unreachable.
  if (now > CHECK_INTERVAL_MS && WiFi.status() == WL_CONNECTED) markHealthy();

  if (digitalRead(BUTTON_WIFI) == HIGH) {
    wifiHeld = 0;
  } else if (!wifiHeld) {
    wifiHeld = now;
  } else if (now - wifiHeld > 3000) {
    WiFiManager().resetSettings();
    ESP.restart();
  }

  if (millis() - lastFlip >= 4000) {
    lastFlip = millis();
    showPage(1 - page);
  }
  delay(20);
}
