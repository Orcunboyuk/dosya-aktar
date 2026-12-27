# Security Policy

## Güvenlik Mimarisi / Security Architecture

KopruPC (`KPC`), yerel ağda ve isteğe bağlı kendi barındırdığınız HTTPS erişim katmanı üzerinden aşağıdaki savunma katmanlarını kullanır:

1. **Tek Kullanımlık QR Eşleştirme (90 sn TTL):** `POST /api/pair` yalnızca masaüstü uygulamasında üretilen, 90 saniye geçerli ve tek kullanımlık bir eşleştirme koduyla çalışır (`secrets.token_urlsafe(18)`).
2. **SHA-256 Hash'li Cihaz Tokenları:** Eşleşen her telefon için benzersiz 256-bit cihaz tokenı üretilir; sunucu tarafında yalnızca SHA-256 özeti (`devices.json`) saklanır ve sabit zamanlı karşılaştırma (`secrets.compare_digest`) yapılır. Cihaz yetkisi tek tıkla iptal edilebilir.
3. **Sadece Eşleşmiş Cihazlar Modu (`paired_only`):** Varsayılan olarak açıktır; en az bir cihaz eşleştirildiğinde yetkisiz tarayıcı/ağ isteklerini engeller.
4. **PIN Brute-Force Koruması:** `POST /api/auth` yalnızca yerel ağda çalışır (`allow_remote_pin: false`), aynı istemci IP'sinden 5 ve genel olarak 15 başarısız denemeden sonra HTTP `429` döndürür.
5. **AES-256-GCM Şifreli Adres Senkronizasyonu:** İsteğe bağlı dinamik adres ve yerel IP listesi, yalnızca eşleşmiş cihazın bildiği 256-bit `sync_key` ile **AES-256-GCM** (12-byte rastgele nonce) şifrelenerek yayınlanabilir.
6. **Dizin Dışına Çıkma (Path Traversal) Koruması:** Tüm dosya okuma/silme/ZIP işlemleri `safe_resolve()` (null-byte + ters eğik çizgi normalizasyonu dahil) ile paylaşılan kök klasörlere hapsedilir.

## Kritik Dosyalar (Asla Paylaşmayın)

- `identity.json` — Bilgisayarınızın `sync_key` ve `sync_topic` değerlerini içerir.
- `devices.json` — Eşleşmiş cihaz token özetlerini içerir.
- `config.json` — Yerel klasör yolları ve özel PIN ayarınızı içerir.

## Güvenlik Açığı Bildirimi

Bir güvenlik açığı tespit ederseniz, lütfen herkese açık issue açmak yerine GitHub **Security Advisories (Private Vulnerability Reporting)** üzerinden bildirin.
