// TTGO T-Display: shows the firmware version and network info, and updates
// itself from the signed releases of one GitHub repo.
#include <Arduino.h>
#include <HTTPClient.h>
#include <NetworkClientSecure.h>
#include <Preferences.h>
#include <TFT_eSPI.h>
#include <Update.h>
#include <WiFi.h>
#include <WiFiManager.h>
#include <esp_mac.h>
#include <esp_ota_ops.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>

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
String updateStatus = "not checked yet";

static String versionName(uint32_t build) {
  return build ? "v1.0." + String(build) : String("dev");
}

static void line(int y, const String &text, uint16_t colour = TFT_WHITE, int font = 2) {
  tft.setTextColor(colour, TFT_BLACK);
  tft.setTextPadding(tft.width());
  tft.drawString(text, 4, y, font);
}

static void drawStatus() {
  bool up = WiFi.status() == WL_CONNECTED;
  line(2, "Firmware " + versionName(FW_BUILD), TFT_GREEN, 4);
  line(32, "SSID: " + (up ? WiFi.SSID() : String("(disconnected)")));
  line(49, "IP:   " + (up ? WiFi.localIP().toString() : String("-")));
  line(66, "GW:   " + (up ? WiFi.gatewayIP().toString() : String("-")));
  line(83, "RSSI: " + (up ? String(WiFi.RSSI()) + " dBm" : String("-")));
  line(100, "MAC:  " + WiFi.macAddress());
  line(118, "Update: " + updateStatus, TFT_YELLOW);
}

static void setStatus(const String &s) {
  updateStatus = s;
  Serial.println("update: " + s);
  drawStatus();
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

static void connectWiFi() {
  WiFi.mode(WIFI_STA);  // radio on: esp_random() is weak without it
  WiFiManager wm;
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);  // from eFuse, so valid before WiFi starts
  char apName[10];
  snprintf(apName, sizeof(apName), "TTGO-%02X%02X", mac[4], mac[5]);

  // Random per-device hotspot password, shown only on the screen.
  String apPass = prefs.getString("appass", "");
  if (apPass.isEmpty()) {
    apPass = String(10000000 + esp_random() % 90000000);
    prefs.putString("appass", apPass);
  }

  wm.setConfigPortalTimeout(180);
  // WiFiManager has its own firmware upload page. Claim its routes first so
  // the only way to update over the air is a signed release.
  wm.setWebServerCallback([&wm]() {
    auto refuse = [&wm]() { wm.server->send(404, "text/plain", "disabled"); };
    wm.server->on("/update", refuse);
    wm.server->on("/u", refuse);
  });
  wm.setShowInfoUpdate(false);
  wm.setAPCallback([apName, apPass](WiFiManager *) {
    tft.fillScreen(TFT_BLACK);
    line(2, "WiFi setup", TFT_CYAN, 4);
    line(36, "1. On your phone, join:");
    line(54, "   " + String(apName), TFT_YELLOW);
    line(72, "   password " + apPass, TFT_YELLOW);
    line(94, "2. Open 192.168.4.1");
    line(116, "Firmware " + versionName(FW_BUILD), TFT_GREEN);
  });

  tft.fillScreen(TFT_BLACK);
  line(2, "Firmware " + versionName(FW_BUILD), TFT_GREEN, 4);
  line(40, "Connecting to WiFi...");

  // Restart on timeout so a router that was merely slow to boot gets retried.
  if (!wm.autoConnect(apName, apPass.c_str())) ESP.restart();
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
  if (checkForUpdate()) markHealthy();
}

void loop() {
  static uint32_t lastCheck = millis(), lastDraw = 0, wifiHeld = 0;
  uint32_t now = millis();

  if (now - lastCheck >= CHECK_INTERVAL_MS || digitalRead(BUTTON_CHECK) == LOW) {
    if (checkForUpdate()) markHealthy();
    lastCheck = millis();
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

  if (now - lastDraw >= 2000) {
    lastDraw = now;
    drawStatus();
  }
  delay(20);
}
