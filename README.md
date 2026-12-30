<h1 align="center">ESP8266 Captive Portal &amp; Voucher Hotspot</h1>

<p align="center">
  <strong>FAMHOTSPOT — Smart Captive Portal &amp; Voucher Wi-Fi Hotspot</strong><br>
  A complete captive portal, voucher / payment manager and web admin dashboard for <strong>NodeMCU 1.0 (ESP-12E, 4 MB flash)</strong>.
</p>

<p align="center">
  <a href="https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest">
    <img src="https://img.shields.io/github/v/release/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot?style=for-the-badge&label=Release&color=0A84FF" alt="Latest release">
  </a>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT License">
  <img src="https://img.shields.io/badge/Platform-ESP8266%20%2F%20NodeMCU%201.0-2EA44F?style=for-the-badge" alt="Platform ESP8266 NodeMCU">
  <img src="https://img.shields.io/badge/Portal-বাংলা%20%2F%20English-E7352C?style=for-the-badge" alt="Portal Bangla and English">
</p>

<p align="center">
  <a href="https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest/download/FAMHOTSPOT-NodeMCU-4MB-full.bin">
    <img src="assets/button-firmware.svg" width="300" alt="Download full firmware BIN">
  </a>
  <a href="https://github.com/isfat-robin/ESP8266-Flasher/releases/latest">
    <img src="assets/button-flasher.svg" width="300" alt="Get ESP8266 Flasher">
  </a>
</p>

FAMHOTSPOT (ESP8266 Captive Portal & Voucher Hotspot) is a smart captive portal and voucher-based Wi-Fi hotspot system built on the ESP8266 (NodeMCU / ESP-12E, 4 MB). The device connects to your router as a Wi-Fi client (STA), broadcasts its own hotspot (SoftAP), controls internet access for clients through vouchers and packages, and lets you manage the entire system from a full-featured web admin panel. Click the **Download Full Firmware BIN** button above to download the single-file firmware; installation for Windows / Linux / Android, first-time setup, features and troubleshooting are covered below.

> **বাংলা সংক্ষিপ্ত:** FAMHOTSPOT (ESP8266 Captive Portal & Voucher Hotspot) হলো ESP8266 (NodeMCU / ESP-12E, 4 MB) ভিত্তিক একটি স্মার্ট ক্যাপ্টিভ পোর্টাল ও ভাউচার-ভিত্তিক ওয়াই-ফাই হটস্পট সিস্টেম। ডিভাইসটি রাউটারের সাথে Wi-Fi ক্লায়েন্ট (STA) হিসেবে যুক্ত হয়ে নিজের হটস্পট (SoftAP) চালায়, ভাউচার/প্যাকেজ দিয়ে ক্লায়েন্টদের ইন্টারনেট অ্যাক্সেস নিয়ন্ত্রণ করে এবং একটি পূর্ণাঙ্গ ওয়েব অ্যাডমিন প্যানেল থেকে সম্পূর্ণ সিস্টেম নিয়ন্ত্রণ করা যায়। উপরের **Download Full Firmware BIN** বাটনে ক্লিক করে এক ফাইলের ফার্মওয়্যার ডাউনলোড করতে পারেন; নিচে Windows / Linux / Android ইনস্টল, প্রথম সেটআপ, ফিচার ও সমস্যা সমাধান দেওয়া আছে।

---

## Screenshots

### Captive portal

| Portal — বাংলা | Portal — English | Connected status |
|---|---|---|
| <img src="screenshots/portal-bn.png" width="230" alt="Captive portal in Bangla"> | <img src="screenshots/portal-en.png" width="230" alt="Captive portal in English"> | <img src="screenshots/portal-connected.png" width="230" alt="Connected status with active session"> |

### Voucher card print preview

<img src="screenshots/voucher-print-preview.png" width="600" alt="Printable voucher cards with QR codes">

### Admin tabs

| Vouchers | Clients |
|---|---|
| <img src="screenshots/admin-vouchers.png" width="460" alt="Vouchers tab"> | <img src="screenshots/admin-clients.png" width="460" alt="Clients tab"> |

| Dashboard | Network |
|---|---|
| <img src="screenshots/admin-dashboard.png" width="460" alt="Admin dashboard"> | <img src="screenshots/admin-network.png" width="460" alt="Network settings tab"> |

---

## Features

- **Captive portal (বাংলা / English)** — mobile-first responsive page with package cards, voucher redemption, free-trial claim, payment instructions, MAC help and a connected-session panel with live countdown. One-tap language switch.
- **Voucher engine** — 150-entry fixed RAM voucher table; `XXXX-XXXX` base36 codes; starter vouchers generated automatically (5 per package); admin-issued `ADMN-XXXX` and free-trial `PAYM-XXXX` codes; custom validity (minutes / days / unlimited); revoke, activate, delete and filter; redeem by code or QR link (`http://<hotspot-ip>/?v=CODE`).
- **Printable voucher cards** — print individual/all vouchers as A4 cards with offline-generated QR codes, package details, price and validity in Bangla; cards open the portal with the voucher pre-filled (no internet needed to render QR).
- **Packages & payments** — up to 8 packages (name, duration, price, description, instructions); bKash/Nagad numbers and instructions, WhatsApp contact and payment-reference guidance; payment walled garden lets unauthenticated clients reach bKash/Nagad domains while everything else is redirected to the portal.
- **Sessions & clients** — 16 concurrent sessions with 64-bit deadlines; short-term plans can pause while offline and resume later (day plans and unlimited plans never pause); live client tracking with recent-client history; per-client IP/MAC view, authorize/disconnect tools and MAC blocklist.
- **Hard network enforcement** — DNS-level captive redirect plus **NetFilter**, a linker-wrapped `ip4_input()` firewall that drops unauthenticated hotspot traffic at the IP layer (even DoH / hard-coded IP bypass attempts) before it can consume NAPT slots. Authenticated traffic is NATed through the upstream router (64-entry NAPT table).
- **Admin dashboard** — dark responsive SPA with Dashboard, Vouchers, Packages, Clients, MACs, Payment, Network, Captive Portal and Settings tabs; live system diagnostics (heap, flash, NAPT, DNS stats, uptime, clock policy); backup & restore of all configuration as one JSON file; factory reset; English/Bangla UI.
- **Network controls** — STA credentials + async scan/test, SoftAP SSID/password/open mode, channel, max clients, AP IP/gateway/subnet, DHCP pool, hotspot enable/disable, optional static STA IP, SNTP timekeeping with clock policy, and a public-range `203.0.113.0/24` preset for Android captive-portal auto-popup.
- **Safe storage** — all settings stored under `/config/` on LittleFS with atomic writes (`*.tmp` → rename); gzip-compressed web assets; backup/restore; first boot and factory reset recreate defaults.

---

## Hardware requirements

| Item | Requirement |
|---|---|
| Board | NodeMCU 1.0 **ESP-12E** (ESP8266) with **4 MB flash** (ESP-12F/12S 4 MB boards normally work; 1 MB/2 MB boards are too small) |
| USB cable | USB **data** cable (not charge-only); CP210x or CH340 driver on Windows (or run `drivers\install-drivers.bat`) |
| Power | Stable 5 V / ≥ 1 A USB supply (brown-outs during Wi-Fi TX cause reboots) |
| Router | 2.4 GHz Wi-Fi with internet access, WPA2 recommended |

> ESP8266 is a **2.4 GHz, single-radio** device: the hotspot shares the channel with the router link and typical NAT throughput is a few Mbps. That is normal for ESP8266 and fine for a small hotspot / hotspot billing demo.

---

## USB-serial drivers (CH340 + CP210x)

If Windows or Linux does not show a COM / serial port for your board, run the one-click driver installer - it handles **both** common USB-UART chips, so you do not need to check which chip your NodeMCU uses.

| Platform | Command | What it does |
|---|---|---|
| **Windows** 10 (1803+) / 11 | double-click [`drivers\install-drivers.bat`](drivers/install-drivers.bat) | Self-elevates, downloads the official WCH CH340/CH341 and Silicon Labs CP210x drivers, verifies their signatures and installs both silently with `pnputil`. |
| **Linux** | `sudo ./drivers/install-drivers.sh` | Loads the built-in `ch341` + `cp210x` kernel modules, installs udev rules, adds you to `dialout` and reloads udev. |
| **Android** | nothing to install | USB-OTG serial support is already built into the Android flasher. |

Windows quick run from a terminal (from the repository root):

```bat
drivers\install-drivers.bat
```

Linux quick run from a clone of this repository:

```bash
chmod +x drivers/install-drivers.sh
sudo ./drivers/install-drivers.sh
```

> **Windows:** no reboot is normally needed - just unplug and reconnect the board, then check **Device Manager -> Ports (COM & LPT)**.  
> **Linux:** log out and log back in (or run `newgrp dialout`) if the script added you to the group, then replug the board.

Full guide, manual download links, verification commands and troubleshooting: **[drivers/README.md](drivers/README.md)**.

---

## Installation

Choose one of the three installation methods below. All prebuilt files are in **[Releases](https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest)**, and the flasher tools are in the separate **[ESP8266-Flasher](https://github.com/isfat-robin/ESP8266-Flasher)** repository.

### Prebuilt firmware images

| File | Size | Flash address | Purpose |
|---|---|---|---|
| [`FAMHOTSPOT-NodeMCU-4MB-full.bin`](https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest/download/FAMHOTSPOT-NodeMCU-4MB-full.bin) | 4,194,304 B (4 MB) | `0x000000` | **One-file full image** — firmware + LittleFS combined; flash only this file |
| [`firmware.bin`](https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest/download/firmware.bin) | 480,128 B | `0x000000` | Firmware only (keeps filesystem/settings; separates advanced flashing) |
| [`littlefs.bin`](https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot/releases/latest/download/littlefs.bin) | 1,024,000 B | `0x300000` | LittleFS filesystem only (portal + admin pages; resets settings/vouchers) |

SHA-256 checksums:

```text
0a1395a1f2b4cfb2e51f8076bb12a67b617f396fd6fa0b648785d8d90bb85d7d  FAMHOTSPOT-NodeMCU-4MB-full.bin
c1461ef379a49125ed3cef87a9b8b96ed6ea3ad18468c99313361e2df855d59d  firmware.bin
7d65664fb3944750ba418807050ab55a39a2ea6c8c0f52b0200d1c41a429cb9d  littlefs.bin
```

> Flashing the **full image** or **LittleFS** replaces all configuration, vouchers and settings. Download a backup from **Admin → Settings → Backup & Restore** first if you want to keep them.

### Method 1 — Windows (recommended, easiest)

Use the **ESP8266-Flasher Portable** app (v1.1.0) — no Python or PlatformIO needed.

1. Download **[`ESP8266-Flasher-Portable.exe`](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest/download/ESP8266-Flasher-Portable.exe)** from [ESP8266-Flasher Releases](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest).
2. Install the board's USB-serial driver once if Windows does not show a COM port (**CP210x** or **CH340**) - easiest: double-click [`drivers\install-drivers.bat`](drivers/install-drivers.bat) to install both automatically. See [drivers/README.md](drivers/README.md).
3. Connect the NodeMCU board with a USB data cable and double-click `ESP8266-Flasher-Portable.exe`.
4. Click **Select BIN File** and choose **`FAMHOTSPOT-NodeMCU-4MB-full.bin`** (leave the firmware address at `0x000000`). This single file writes firmware + LittleFS together.
   - Alternatively choose `firmware.bin` and `littlefs.bin` as separate files (addresses `0x000000` and `0x300000`), or choose the project folder to build from source.
5. Pick the board's COM port (for example `COM7`), leave **Baud** on **Auto** and click **FLASH**. Wait for verification to finish; the board restarts automatically.

<img src="https://raw.githubusercontent.com/isfat-robin/ESP8266-Flasher/main/screenshots/windows-fullbin.png" width="520" alt="Windows flasher with full BIN selected">

*The Windows flasher with a single BIN selected — see [ESP8266-Flasher README](https://github.com/isfat-robin/ESP8266-Flasher#readme) for full usage, project-folder mode and ERASE FLASH.*

### Method 2 — Linux

Download **[`ESP8266-Flasher-Linux-x86_64.tar.gz`](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest/download/ESP8266-Flasher-Linux-x86_64.tar.gz)** from [ESP8266-Flasher Releases](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest), then:

```bash
tar -xzf ESP8266-Flasher-Linux-x86_64.tar.gz
cd ESP8266-Flasher-Linux
chmod +x ESP8266-Flasher install.sh
./install.sh          # optional: udev rule + dialout group + menu entry
./ESP8266-Flasher
```

In the app click **Select BIN File**, pick `FAMHOTSPOT-NodeMCU-4MB-full.bin` (firmware address `0x000000`), select the serial port, leave baud on **Auto** and press **FLASH**. Full guide: [ESP8266-Flasher Linux docs](https://github.com/isfat-robin/ESP8266-Flasher/blob/main/linux/README.md).

> **No `/dev/ttyUSB0`?** From a clone of this repository run `sudo ./drivers/install-drivers.sh` to load the `ch341` + `cp210x` modules, install udev rules and add your user to `dialout` - see [drivers/README.md](drivers/README.md).

### Method 3 — Android (USB-OTG)

Download **[`ESP8266-Flasher.apk`](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest/download/ESP8266-Flasher.apk)** from [ESP8266-Flasher Releases](https://github.com/isfat-robin/ESP8266-Flasher/releases/latest).

1. Install the APK on an Android 5.0+ phone (allow "Install unknown apps" for the file manager when asked).
2. Connect the NodeMCU board to the phone with a USB-OTG adapter and a USB **data** cable.
3. Open **ESP Flasher**, choose the **Full Program (.bin)** mode, tap the **Full program .bin** slot and pick **`FAMHOTSPOT-NodeMCU-4MB-full.bin`** (address `0x000000`).
4. Select the USB serial device, leave baud on **Auto**, tap **FLASH** and allow the Android USB permission prompt. Do not unplug the board while flashing.

Full guide: [ESP8266-Flasher Android docs](https://github.com/isfat-robin/ESP8266-Flasher/blob/main/android/README.md). The Android app flashes pre-built `.bin` files only; it cannot build the project.

---

## First boot & setup

1. **Connect to the hotspot.** After flashing, the board starts an open Wi-Fi hotspot named **`FAMHOTSPOT-Diag`** with IP **`192.168.4.1`**.
2. **Open the admin panel.** Browse to **`http://192.168.4.1/admin`** and log in with the default password **`admin`**. Change the password in **Settings** immediately.
3. **Connect your router (STA).** Open **Network**, scan/select your 2.4 GHz Wi-Fi, enter its password and save. The board connects as a client and gets a LAN IP from your router (find it on the router's client list or in the dashboard). From the router's LAN you can open `http://<sta-ip>/admin`; `http://192.168.4.1/admin` also keeps working while connected to the hotspot.
4. **Configure the hotspot.** In **Network** set the hotspot SSID/password (or keep open), channel, max clients, IP/subnet and DHCP pool. The default open AP is convenient for setup; set a WPA2 password for public use.
5. **Set up packages, payment and portal.** Use **Packages** for plans and prices, **Payment** for bKash/Nagad/WhatsApp details, **Captive Portal** for branding/texts, free-trial minutes and custom link, and **Settings** for admin password, language, clock policy, backup/restore and factory reset.
6. **Vouchers.** Open **Vouchers** to view the 15 starter vouchers (5 per default package), generate more, issue admin/free-trial codes, filter, export, or **Print** ready voucher cards with QR codes.
7. **Test as a client.** Connect a phone/laptop to the hotspot SSID; the captive portal should open automatically (or open any HTTP site). Redeem a voucher or claim the free trial and confirm **Connected** + internet access.

### Default values (after flash / factory reset)

| Setting | Default |
|---|---|
| Hotspot SSID | `FAMHOTSPOT-Diag` (open) |
| Hotspot IP / gateway | `192.168.4.1` / `192.168.4.1` (subnet `255.255.255.0`) |
| DHCP pool | `192.168.4.100` – `192.168.4.200` |
| Admin URL | `http://192.168.4.1/admin` |
| Admin password | `admin` |
| Packages | Basic (৳10), Standard (৳25), Premium (৳50) |
| Starter vouchers | 15 total (5 per default package) |
| Portal language | English admin; portal supports বাংলা / English toggle |
| Free trial | Enabled with a per-device daily limit (configurable in Captive Portal) |

If you need Android's "Sign in to network" auto-popup, **Settings → Hotspot IP preset → `203.0.113.0/24`** uses a public documentation range so Android does not classify the portal as a private IP. The board's own IP changes to `203.0.113.1`; the admin URL becomes `http://203.0.113.1/admin` while connected to the hotspot.

---

## Admin dashboard panels

| Tab | What it does |
|---|---|
| **Dashboard** | Live system overview: internet/upstream/hotspot status, AP clients, authenticated clients, live sessions, uptime, heap/flash, NAPT/DHCP/DNS stats, voucher usage, per-package issued/redeemed counts, firmware diagnostics, clock and network summary |
| **Vouchers** | Voucher table (status, package, time/validity, used-by MAC), generate vouchers, filters, CSV export, print voucher cards / QR codes, revoke/activate/delete |
| **Packages** | Create/edit up to 8 packages: name, duration (minutes/days/unlimited), price, description, instructions |
| **Clients** | Connected/recent clients, IP/MAC, session controls, authorize/disconnect, block/unblock MACs |
| **MACs** | MAC blocklist management |
| **Payment** | bKash/Nagad numbers + instructions, WhatsApp number, payment reference instructions |
| **Network** | STA Wi-Fi scan/connect, SoftAP settings, IP/DHCP pool, hotspot on/off, static STA IP, hotspot presets, network tests |
| **Captive Portal** | Portal title/subtitle/welcome/support/terms, free-trial minutes, custom link |
| **Settings** | Admin password, UI language, clock policy, backup/restore, factory reset, diagnostics/device log |

---

## Build from source (PlatformIO)

**Prerequisites:** [PlatformIO Core](https://platformio.org/install/cli) (or VS Code + PlatformIO IDE), Python 3, USB-serial driver.

```bash
git clone https://github.com/isfat-robin/ESP8266-Captive-Portal-Voucher-Hotspot.git
cd ESP8266-Captive-Portal-Voucher-Hotspot
pio run -e nodemcuv2                 # build firmware -> .pio/build/nodemcuv2/firmware.bin
pio run -e nodemcuv2 -t buildfs      # build LittleFS -> .pio/build/nodemcuv2/littlefs.bin
pio run -e nodemcuv2 -t upload       # flash firmware (COM port)
pio run -e nodemcuv2 -t uploadfs     # flash LittleFS
```

- Platform: `espressif8266@4.2.1`, board `nodemcuv2`, framework `arduino`, ESP8266 Arduino Core 3.1.2, 4 MB flash, CPU 160 MHz.
- `scripts/sync_gzip_assets.py` runs automatically before every build and regenerates deterministic `data/*.html.gz` files; the web server serves `.gz` when the browser supports gzip.
- `scripts/reset_after_upload.py` pulses RTS/DTR after upload so CH340 boards restart without a power cycle.
- `ESPAsyncWebServer` 3.12.1 is vendored under `lib/` with heap-safety patches; `ESPAsyncTCP@^2.0.0` is pulled by PlatformIO.
- In the **Windows/Linux flasher**, select the cloned project folder (`ESP8266-Captive-Portal-Voucher-Hotspot`) to build and flash from source in one click.

### Creating a merged full image from local build output

After building (`pio run -e nodemcuv2` and `pio run -e nodemcuv2 -t buildfs`), run:

```bash
python scripts/make_full_bin.py
```

The script combines `.pio/build/nodemcuv2/firmware.bin` and `.pio/build/nodemcuv2/littlefs.bin` into `bin/FAMHOTSPOT-NodeMCU-4MB-full.bin`:

- bytes `0x000000..len(firmware.bin)` = `firmware.bin`
- bytes `0x300000..0x300000+len(littlefs.bin)` = `littlefs.bin`
- all remaining bytes = `0xFF` up to 4 MB
- it checks that firmware does not overlap the filesystem region and prints the SHA-256 of the merged image

Flash the merged file at `0x000000` with the Windows/Linux flasher's **Select BIN File** or the Android app's **Full Program (.bin)** mode.

---

## Project structure

```text
ESP8266-Captive-Portal-Voucher-Hotspot/
├── platformio.ini              PlatformIO build configuration
├── src/
│   ├── main.cpp                boot sequence + cooperative loop()
│   ├── config.h / pch.h        build-time constants
│   ├── auth/                   AuthState (IP auth table), AdminAuth (SHA-256 login, sessions, blocklist)
│   ├── business/               VoucherEngine, PackageManager, PaymentManager, PortalManager
│   ├── core/                   Config (atomic LittleFS stores), TimeManager (SNTP/clock policy), MacUtil
│   ├── net/                    NetworkManager (STA+AP+NAPT), DnsDhcpManager, NetFilter (IP-layer firewall), ClientTracker, DhcpNameSniffer
│   ├── sys/                    SessionManager, SystemMonitor, Logger
│   └── web/                    WebPortal, AdminApi, WebUtil
├── data/
│   ├── index.html              captive portal UI (+ index.html.gz)
│   └── admin.html              admin dashboard SPA (+ admin.html.gz)
├── lib/
│   └── ESPAsyncWebServer/      vendored async web server with heap-safety patches
├── scripts/
│   ├── sync_gzip_assets.py     deterministic .html.gz pre-build sync
│   ├── reset_after_upload.py   post-upload RTS/DTR reset
│   └── make_full_bin.py        merged 4 MB flash-image builder
├── drivers/
│   ├── install-drivers.bat     Windows one-click installer (CH340 + CP210x)
│   ├── install-drivers.sh      Linux module + udev + permission setup
│   └── README.md               driver installation, verification & troubleshooting
├── assets/                     README download-button SVGs
├── screenshots/                portal, voucher print and admin screenshots
├── LICENSE                     MIT License
├── README.md                   this file
└── .gitignore
```

---

## Configuration & data storage

All persistent state lives on LittleFS under `/config/` and is written atomically (`*.tmp` then rename):

| File | Contents |
|---|---|
| `/config/network.json` | STA SSID/password, SoftAP SSID/password/open flag/channel/max clients, AP IP/gateway/subnet, DHCP pool, hotspot enable, auto-connect, clock policy, UI language, optional static STA IP |
| `/config/vouchers.json` | up to 150 vouchers: code, status, package, timestamps, used-by MAC, validity/custom TTL |
| `/config/packages.json` | up to 8 packages (name, TTL, price, description, instructions) |
| `/config/payments.json` | bKash/Nagad numbers and instructions, WhatsApp, reference guidance |
| `/config/portal.json` | portal texts, free-trial minutes, custom link |
| `/config/admin.json` | admin salt + SHA-256 hash, session epoch, blocked MAC list |
| `/config/admin_sessions.json` | persisted admin session tokens |
| `/config/free_trials.json` | per-device daily free-trial ledger |
| `/config/clients.json` | recent-client history ring |
| `/config/sessions.json` | live session mirror (restored after reboot) |

Use **Admin → Settings → Download Backup** to save everything as one JSON file; **Restore Backup** reboots the device after applying it. **Factory Reset** deletes all configuration and returns to the default AP and admin password `admin`.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Board not detected / no COM port | Use a USB **data** cable; run `drivers\install-drivers.bat` (Windows) or `sudo ./drivers/install-drivers.sh` (Linux) to install CP210x + CH340 automatically; press Refresh; close serial monitors |
| `Failed to connect` / `Timed out waiting for packet header` | Hold **FLASH/BOOT (GPIO0)**, tap **RST**, release FLASH when upload starts; try 115200 baud; try another USB port/cable |
| Board reboots or Wi-Fi drops | Use a stable 5 V / ≥ 1 A supply; check the router is **2.4 GHz** (ESP8266 cannot join 5 GHz-only SSIDs) |
| Cannot open admin page on router LAN | Check the board's STA IP in the router/Admin dashboard; ensure the PC is on the same LAN; `http://192.168.4.1/admin` works from the hotspot |
| Captive portal does not auto-popup | Open a plain `http://` site (HTTPS sites may not redirect); on Android use the `203.0.113.0/24` hotspot preset; clear the phone's browser cache/captive-portal session |
| Client shows Connected but no internet | Verify STA status = Connected and internet = true in Dashboard; check router DNS/internet; on Android/iOS disable "Private DNS"/DoH if the portal is being bypassed |
| Clock shows invalid / expiring vouchers behave oddly | The board needs NTP (router internet access) once to sync time; check clock policy in Settings |
| Forgot admin password | Factory reset from the device (or reflash full image/LittleFS); default password returns to `admin` |
| Vouchers disappeared after flashing | Flashing the full image or LittleFS erases settings/vouchers; restore a backup or regenerate |
| Only ~4–6 clients / low speed | ESP8266 single-radio hardware limit (NAPT table 64 entries, shared channel); not a bug |
| Build fails with missing libraries | Run `pio run -e nodemcuv2` from the repository root so `lib/ESPAsyncWebServer` is used; ensure PlatformIO has internet for `ESPAsyncTCP` on first build |

---

## Limitations & notes

- **ESP8266 / ESP-12E with 4 MB flash only**; 1 MB/2 MB boards cannot fit this firmware + LittleFS.
- **Single 2.4 GHz radio:** the hotspot shares the router's channel; throughput is a few Mbps and concurrent clients are limited by RAM/NAPT.
- The captive portal is designed for normal hotspot use; a determined user with physical control can always bypass software controls. NetFilter blocks unauthenticated IP traffic from hotspot clients, and bKash/Nagad walled-garden domains are intentionally allowed for payments.
- SNTP time sync requires STA internet; when the clock is invalid the configured clock policy applies (default blocks voucher use until time is valid, while unlimited/free-trial rules follow the policy set in Settings).
- `ESPAsyncWebServer` is vendored with project-specific patches; replace or update it carefully.

---

## Credits

- **Isfat Robin** — firmware, captive portal, admin dashboard and ESP8266-Flasher tools.
- **ESP8266 Arduino Core 3.1.2** / `espressif8266` PlatformIO platform.
- **ESPAsyncWebServer** (vendored 3.12.1 with modifications) and **ESPAsyncTCP** — see `lib/ESPAsyncWebServer/LICENSE`.
- **PlatformIO** build system and **esptool.py**.
- Flasher tools are maintained in a separate repository: **[isfat-robin/ESP8266-Flasher](https://github.com/isfat-robin/ESP8266-Flasher)**.

## License

MIT License — Copyright (c) 2026 Isfat Robin. See [LICENSE](LICENSE).
Third-party libraries retain their own licenses.
