# ttgo-ota

Firmware for a LILYGO TTGO T-Display (ESP32). Shows the firmware version and
network info, and updates itself from this repo's releases.

## Release
Push to `main`. GitHub Actions builds, signs and publishes release `vN`
(shown on the device as `v1.0.N`). Devices check every 5 minutes.

## First flash (USB)
Download `firmware.factory.bin` from the latest release, then:

    esptool --chip esp32 --port COM3 write-flash 0x0 firmware.factory.bin

This erases saved WiFi settings.

## Device
- **First boot:** scan the QR code to join the `TTGO-xxxx` hotspot (or use the password on screen), then open `192.168.4.1`. The password is the last 8 hex digits of the MAC, so anyone nearby can work it out while the hotspot is up.
- **Status page:** `http://<device IP>/`, read-only, visible to anyone on the network.
- **Button GPIO35:** check for an update now.
- **Button GPIO0, hold 3 s:** forget WiFi.

## How updates are restricted
- The download URL is fixed to this repo, over verified TLS.
- The image must be signed with the `SIGNING_KEY` repo secret; `src/pubkey.h` holds the public half.
- Only newer build numbers install. A build that fails to connect is rolled back and skipped.

Anyone who can push to `main` can ship firmware to the device. If `SIGNING_KEY`
is lost, generate a new pair and reflash over USB.
