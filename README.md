# KopruPC — Windows ↔ Mobil Yerel Dosya Aktarımı, Canlı Ekran/Kamera ve Uzaktan Kontrol

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Platform: Windows + Web/PWA](https://img.shields.io/badge/Platform-Windows%20%2B%20PWA%2FAndroid-22c55e.svg)](#mimari)

**KopruPC (`KPC`)**, Windows bilgisayarınız ile telefonunuz/tarayıcınız arasında **bulut hesabı veya zorunlu üçüncü parti sunucu olmadan** çalışan yerel-öncelikli (local-first) açık kaynaklı bir PC ↔ mobil köprü uygulamasıdır.

- **Çift yönlü dosya aktarımı** (klasör tarama, arama, tek tıkla ZIP, HTTP `Range` video akışı, büyük dosyalarda **8 MB parçalı yükleme**)
- **Canlı ekran & webcam yayını** (çoklu monitör seçimi, düşük gecikmeli MJPEG, imleç çizimi, istek üzerine kamera + snapshot)
- **Uzaktan fare, trackpad, klavye ve medya kontrolü** (Win32 `SendInput` Unicode, Türkçe QWERTY sanal klavye, iki parmakla kaydırma)
- **Uygulama yöneticisi & PowerShell terminali** (isteğe bağlı UAC yönetici modu, aktif süreçleri listele/aç/kapat, `allow_terminal` ayar anahtarı)
- **Sistem telemetri, güç & pano** (CPU, RAM, Disk, Pil, Uptime, kilit/uyku/zamanlı kapatma, çift yönlü pano ve hızlı not paylaşımı)
- **Sağ tık → `KPC ile Gönder` (Hotspot + Çift QR):** Dosya/klasör/çoklu seçimi `paylasilanlar` içine kopyalar, PC hotspot'unu otomatik açar (kapatınca açık kalır) ve Wi-Fi + tek tıkla indirme QR'ını açar (`SendTo` destekli)
- **Sıfır kurulum yerel keşif** (saf Python mDNS yanıtlayıcı: `http://koprupc.local`, Wi-Fi/Hotspot IP seçici, kurulabilir PWA)
- **Görev Yöneticisi'nde kendi adı ve ikonuyla (`KopruPC.exe`)** çalışması için PyInstaller derleme desteği

> **English Summary:** Local-first Windows PC ↔ Mobile bridge suite (`KopruPC` / `KPC`) with chunked bidirectional file transfer, zero-dependency mDNS (`koprupc.local`), on-demand MJPEG screen & webcam streaming, native Win32 remote mouse/keyboard/media/power control, clipboard sync, remote app manager & optional PowerShell terminal, PWA support, one-time QR pairing, and PyInstaller build support.

---

## Mimari

```
┌────────────────────────────────────────────┐
│             Windows PC (Desktop)           │
│  app.py      (Tkinter UI + Tray + QR)      │
│  server.py   (HTTP/1.1 + mDNS + MJPEG +    │
│               Win32 Input + Telemetry +    │
│               Apps/Terminal + PWA)         │
│  security.py (QR Pair + SHA-256 + AES-GCM) │
│  antigravity_bridge.py (Optional AI tab)   │
└─────────────────────┬──────────────────────┘
                      │ Yerel Ağ (Wi-Fi / Hotspot)
                      │ http://koprupc.local  veya  http://<pc-ip>
                      ▼
┌────────────────────────────────────────────┐
│       Mobil Tarayıcı / PWA / Android       │
│  - Dosya yöneticisi (PC↔Tel)               │
│  - Canlı Ekran / Kamera & Trackpad         │
│  - Sistem Telemetri / Uygulamalar / Not    │
└────────────────────────────────────────────┘
```

---

## Hızlı Kurulum (Windows)

### 1. Gereksinimler
- **Windows 10 / 11**
- **Python 3.10+** (`tkinter` dahil)

### 2. Bağımlılıkları Yükle
```powershell
git clone https://github.com/Orcunboyuk/dosya-aktar.git
cd dosya-aktar
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Çalıştır
```powershell
# Masaüstü arayüzü ile başlat
python app.py

# Arka planda sistem tepsisinde başlat
pythonw app.py --tray

# Sadece başsız (headless) sunucu
python server.py
```

### 4. Görev Yöneticisi'nde `KopruPC.exe` Olarak Çalıştırmak (İsteğe Bağlı)
PyInstaller ile `pythonw.exe` yerine kendi adı ve `KPC` ikonuyla çalışan `KopruPC.exe` üretebilirsiniz:
```powershell
pip install pyinstaller
pyinstaller --noconfirm --clean --onedir --noconsole `
  --name KopruPC --icon app.ico `
  --hidden-import pystray._win32 `
  --hidden-import PIL._tkinter_finder `
  --hidden-import mss.windows `
  --hidden-import cv2 `
  app.py
```

İlk çalıştırmada `paylasilanlar/`, `yuklenenler/`, `config.json`, `identity.json` ve `devices.json` yerelde oluşturulur ve `.gitignore` ile repo dışında tutulur.

---

## Opsiyonel Uzak Erişim / Hub Yapılandırması

Bu açık kaynak sürümü **hiçbir üçüncü parti bulut servisi veya sabit sunucu adresi içermez** — varsayılan olarak tamamen yerel ağda çalışır. İsterseniz kendi HTTPS reverse-proxy/tünel aracınızı veya kendi hub sunucunuzu ortam değişkenleriyle bağlayabilirsiniz:

- `KOPRUPC_HUB_URL`: İsteğe bağlı kendi barındırdığınız hub/portal URL'si.
- `KOPRUPC_TUNNEL_BIN`: İsteğe bağlı yerel uzak tünel çalıştırıcısının yolu.

> **Güvenlik notu:** Uzaktan gelen kimliksiz isteklerde PIN girişi varsayılan olarak kapalıdır (`allow_remote_pin: false`). Uzak erişim için tek kullanımlık QR eşleştirme veya kendi HTTPS proxy/HMAC handoff katmanınızı kullanın.

---

## HTTP API Özeti

| Method | Endpoint | Açıklama |
|---|---|---|
| `POST` | `/api/pair` | 90 sn'lik tek kullanımlık QR kodu ile cihaz eşleştirme |
| `POST` | `/api/auth` | Yerel ağ PIN doğrulama (rate-limit korumalı) |
| `POST` | `/api/quick_share` | Sağ tık hızlı paylaşım tokenı üretir (loopback/yetkili) |
| `GET` | `/q/<token>` | PIN sormadan süreli hızlı indirme (tek dosya veya ZIP) |
| `GET` | `/api/ping` | Cihaz durumu, yerel IP'ler ve aktif izinler |
| `GET` | `/api/list?area=share\|upload&path=` | Klasör içeriğini listele |
| `GET` | `/file?area=...&path=...&dl=0\|1` | Dosya görüntüleme/indirme (`Range` destekli) |
| `GET` | `/zip?path=` | Paylaşılan klasörü ZIP olarak indir |
| `POST` | `/upload?name=` | Tek parça dosya yükleme |
| `POST` | `/upload/chunk?id=&name=&offset=&done=` | Büyük dosyalar için 8 MB parçalı yükleme |
| `DELETE` | `/api/delete?area=upload&path=` | Yüklenen dosyayı sil |
| `GET` | `/screen/stream?q=60&mon=1` | Canlı ekran MJPEG akışı |
| `GET` | `/camera/stream?q=75` | Canlı webcam MJPEG akışı |
| `POST` | `/api/control` | Fare, trackpad, klavye ve kısayol kontrolü |
| `GET` | `/api/system/stats` | CPU, RAM, Disk, Pil ve Uptime telemetrisi |
| `GET/POST` | `/api/clipboard` | PC panosunu oku / yaz |
| `GET` | `/api/apps/list` | Açık uygulamaları/süreçleri listele |
| `POST` | `/api/apps/launch` / `/api/apps/kill` | Uygulama başlat / kapat (kritik sistem süreçleri korumalı) |
| `POST` | `/api/terminal/run` | PowerShell komutu çalıştır (`allow_terminal` açıkken) |
| `POST` | `/api/system/open_url` | PC tarayıcısında URL aç (`http`/`https`) |
| `POST` | `/api/system/power` | `lock`, `screen_off`, `sleep`, `shutdown_timer`, `shutdown_cancel` |
| `GET/POST` | `/api/note` | PC ↔ Telefon hızlı metin/not paylaşımı |

---

## Testleri Çalıştırma

```powershell
python -m unittest discover -s tests -v
```

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır. Güvenlik mimarisi ve açık bildirimi için [SECURITY.md](SECURITY.md) dosyasına bakın.
