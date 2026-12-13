# Katkıda Bulunma / Contributing

DosyaAktar'a katkı sağlamak için:

1. Repoyu fork'layın ve yeni bir branch açın (`git checkout -b feat/ozellik-adi`).
2. Değişikliklerinizi yaptıktan sonra testleri çalıştırın:
   ```bash
   python -m unittest discover -s tests -v
   ```
3. Kişisel çalışma dosyalarının (`identity.json`, `devices.json`, `config.json`, `paylasilanlar/`, `yuklenenler/`, `cloudflared.exe`, `*.apk`) commit edilmediğinden emin olun.
4. Değişiklik amacını ve test sonuçlarını açıklayan bir Pull Request açın.
