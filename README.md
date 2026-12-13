# DosyaAktar — Windows ↔ Android Dosya Aktarımı, Canlı Ekran/Kamera ve Uzaktan Kontrol Paketi

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Platform: Windows + Android](https://img.shields.io/badge/Platform-Windows%20%2B%20Android-22c55e.svg)](#mimari)

**DosyaAktar**, Windows bilgisayarınız ile Android telefonunuz (veya herhangi bir mobil/masaüstü tarayıcı) arasında **bulut hesabı veya üçüncü parti sunucu olmadan** yüksek hızlı çift yönlü dosya aktarımı, canlı PC ekran/webcam yayını, dokunmatik/trackpad uzaktan fare-klavye kontrolü, pano senkronizasyonu ve sistem telemetrisi sunan yerel-öncelikli (local-first) açık kaynaklı bir araçtır.

> **English Summary:** Local-first Windows PC ↔ Android suite featuring chunked bidirectional file transfer, zero-dependency mDNS (`dosyaaktar.local`), on-demand MJPEG screen & webcam streaming, native Win32 remote mouse/keyboard/media/power control, clipboard sync, Cloudflare Quick Tunnel remote access, one-time QR pairing, and AES-256-GCM encrypted dynamic tunnel discovery via `ntfy.sh`.

---

## Özellikler

| Modül | Yetenekler |
|---|---|
| **Çift Yönlü Dosya Aktarımı** | PC → Telefon klasör tarama, arama, tek tıkla ZIP indirme, HTTP `Range` (video ileri sarma/kaldığı yerden devam). Telefon → PC sürükle-bırak, çoklu paralel yükleme, büyük dosyalarda **8 MB parçalı (chunked) yükleme** (Cloudflare 100 MB limitini aşar). |
| **Canlı Ekran & Uzaktan Kontrol** | Çoklu monitör seçimi (`mss` + OpenCV/Pillow), düşük gecikmeli MJPEG akışı, imleç çizimi, tam ekran HUD, **Doğrudan Dokun** ve **Trackpad** modu, iki parmakla kaydırma, Türkçe QWERTY sanal PC klavyesi, canlı telefon klavyesi ve Win32 `SendInput` Unicode yazma. |
| **Canlı PC Webcam** | İstek geldiğinde açılan, 3 saniye izleyici kalmayınca otomatik kapanan MJPEG kamera yayını + anlık fotoğraf (snapshot) indirme. |
| **Sistem Telemetri & Güç** | Canlı CPU, RAM, Disk, Pil/Şarj durumu, Uptime; çift yönlü **PC Panosu (Clipboard)** senkronizasyonu; PC'de link açma; Medya/Ses kumandası; Kilitle, Ekranı Kapat, Uyku ve Zamanlı Kapatma (`30/60 dk` + iptal). |
| **Sıfır Kurulum Yerel + Uzaktan Bağlantı** | Saf Python **mDNS yanıtlayıcı** (`http://dosyaaktar.local`), Hotspot/Wi-Fi IP seçici, tek tıkla **Cloudflare Quick Tunnel** (`*.trycloudflare.com`) ve Android uygulamasında **LAN → Kayıtlı Tünel → Şifreli Beacon** otomatik geçişi. |
| **Güvenlik** | 90 sn tek kullanımlık QR eşleştirme, SHA-256 hash'li cihaz tokenları, `paired_only` modu, cihaz yetkisi iptali, PIN brute-force rate limiting (5 deneme/dk), AES-256-GCM şifreli adres senkronizasyonu ve path-traversal koruması. |
| **Masaüstü & Android Uygulaması** | Sistem tepsisinde (System Tray) boşta %0 CPU ile çalışan karanlık tema Tkinter uygulaması + QR tarayıcılı, çoklu PC destekli, uygulama içi OTA güncellemeli yerel Android uygulaması (`android/`). |

---

## Mimari

```
┌───────────────────────────────────────────┐
│            Windows PC (Desktop)           │
│  app.py (Tkinter UI + System Tray + QR)   │
│  server.py (HTTP/1.1 + mDNS + MJPEG +     │
│             Win32 Input + Telemetry)      │
│  security.py (QR Pair + SHA-256 + AESGCM) │
└───────┬──────────────────────────┬────────┘
        │ Yerel Ağ (Wi-Fi/Hotspot) │ Uzaktan (Cloudflare Quick Tunnel)
        │ http://dosyaaktar.local  │ https://<random>.trycloudflare.com
        │                          │    ▲
        │                          │    │ AES-256-GCM şifreli adres yayını
        │                          │    └────────► ntfy.sh/<random_topic>
        ▼                          ▼                        │
┌───────────────────────────────────────────┐               │
│          Android App / Web Browser        │◄──────────────┘
│  MainActivity.java  (QR Pair + Auto-Probe)│  Otomatik güncel tünel keşfi
│  CryptoSync.java    (AES-256-GCM Decrypt) │
│  ControlActivity.java (WebView + Cookie)  │
└───────────────────────────────────────────┘
```

---

## Hızlı Kurulum (Windows)

### 1. Gereksinimler
- **Windows 10 / 11**
- **Python 3.10+** (`tkinter` dahil — standart Python kurulumuyla gelir)
- *(İsteğe bağlı, uzaktan erişim için)* [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)

### 2. Bağımlılıkları Yükle
```powershell
git clone https://github.com/Orcunboyuk/dosya-aktar.git
cd dosya-aktar
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Uzaktan Erişim İçin `cloudflared` (İsteğe Bağlı)
`app.py`, hem proje klasöründeki `cloudflared.exe` dosyasını hem de sistem `PATH` içindeki `cloudflared` komutunu otomatik bulur:
```powershell
winget install Cloudflare.cloudflared
```
*(Alternatif olarak resmi `cloudflared-windows-amd64.exe` dosyasını indirip `cloudflared.exe` adıyla proje kök dizinine koyabilirsiniz.)*

### 4. Uygulamayı Başlat
```powershell
# Masaüstü arayüzü ile başlat
python app.py

# Veya arka planda sistem tepsisinde başlat
pythonw app.py --tray

# Sadece başsız (headless) sunucu olarak başlat
python server.py
```

İlk çalıştırmada `paylasilanlar/`, `yuklenenler/`, `config.json`, `identity.json` ve `devices.json` otomatik olarak yerelde oluşturulur (tümü `.gitignore` içindedir).

---

## Android Uygulamasını Derleme

`android/` klasörü bağımsız bir Android Gradle projesidir (`minSdk 24`, `targetSdk 34`, Java 17):

1. Android Studio ile `android/` klasörünü açın (veya JDK 17 + Android SDK kurulu ortamda Gradle çalıştırın).
2. Debug veya imzalı Release APK üretin:
   ```powershell
   cd android
   gradle assembleRelease
   ```
3. Üretilen APK'yı telefonunuza kurun.
4. PC uygulamasında **📱 Eşleştir** butonuna tıklayın ve Android uygulamasından **+ Yeni PC Eşleştir (QR Okut)** ile kodu okutun.

> **Uygulama İçi Güncelleme (OTA):** Derlediğiniz yeni APK'yı PC'de `DosyaAktar.apk` adıyla proje kök dizinine koyup `apk_version.json` içindeki `versionCode` değerini artırırsanız, eşleşmiş Android istemcisi otomatik güncelleme uyarısı gösterir.

---

## HTTP API Özeti

| Method | Endpoint | Açıklama |
|---|---|---|
| `POST` | `/api/pair` | 90 sn'lik tek kullanımlık QR kodu ile cihaz eşleştirme |
| `POST` | `/api/auth` | Web tarayıcı için PIN doğrulama (60 sn'de 5 deneme limiti) |
| `GET` | `/api/ping` | Cihaz durumu, yerel IP'ler ve aktif izinler |
| `GET` | `/api/list?area=share\|upload&path=` | Klasör içeriğini JSON olarak listele |
| `GET` | `/file?area=...&path=...&dl=0\|1` | Dosya görüntüleme/indirme (`Range` destekli) |
| `GET` | `/zip?path=` | Paylaşılan klasörü anında ZIP olarak indir |
| `POST` | `/upload?name=` | Tek parça dosya yükleme |
| `POST` | `/upload/chunk?id=&name=&offset=&done=` | Büyük dosyalar için 8 MB parçalı yükleme |
| `DELETE` | `/api/delete?area=upload&path=` | Yüklenen dosyayı sil |
| `GET` | `/screen/stream?q=60&mon=1` | Canlı ekran MJPEG akışı |
| `GET` | `/camera/stream?q=75` | Canlı webcam MJPEG akışı |
| `POST` | `/api/control` | Fare, trackpad, klavye, kısayol ve OSK kontrolü |
| `GET` | `/api/system/stats` | CPU, RAM, Disk, Pil ve Uptime telemetrisi |
| `GET/POST` | `/api/clipboard` | PC panosunu oku / yaz |
| `POST` | `/api/system/open_url` | PC tarayıcısında URL aç (`http`/`https`) |
| `POST` | `/api/system/power` | `lock`, `screen_off`, `sleep`, `shutdown_timer`, `shutdown_cancel` |
| `GET/POST` | `/api/note` | PC ↔ Telefon hızlı metin/not paylaşımı |

---

## Testleri Çalıştırma

```powershell
python -m unittest discover -s tests -v
```

---

## Sık Karşılaşılan Sorunlar

- **Telefon yerel IP'ye bağlanamıyor:** Ayarlar sekmesindeki **🛡 Güvenlik Duvarı İzni** butonuna tıklayarak Windows Firewall'a (Public + Private) otomatik kural ekleyin.
- **Port 80 kullanımda:** Sunucu otomatik olarak `80 → 8000 → 8080 → 8888` portlarından ilk boş olanına geçer; Ayarlar sekmesinden özel port tanımlayabilirsiniz.
- **Kamera yayını çalışmıyor:** `opencv-python` paketinin kurulu olduğundan ve başka bir uygulamanın kamerayı kilitlemediğinden emin olun.

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır. Güvenlik mimarisi ve açık bildirimi için [SECURITY.md](SECURITY.md) dosyasına bakın.
