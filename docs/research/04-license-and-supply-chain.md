# 04 · Lisans ve tedarik zinciri

13 Aralık 2026 · [Envanter](03-upstream-inventory.md) doğrudan lisans bağlantılarını ve sürümleri içerir. VERIFIED metin ve paket beyanı, INFERRED aşağıdaki mühendislik kararları. Hukuki görüş veya dağıtım onayı verilmedi. **Yayın kapısı kapalı.** Ürün lisansı, hedef ülkeler, gerçek binary içeriği ve transitif graf kesinleşmedi.

## Hangi materyal hangi koşulla alınabilir?

|Materyal|Önerilen işlem|
|---|---|
|Özgün Rust kabuğu ve protokol|İzin verici lisans adayı MIT OR Apache-2.0. Sahip onayı bekle. Dışarıdan alınan kodun lisansını kendi lisansımızla değiştirme.|
|MIT, ISC, BSD, Apache bileşenleri|Seçilen lisans ve hak sahibi kayıtlarını dosya ve paket bazında koru. [Apache §4](https://www.apache.org/licenses/LICENSE-2.0) için değişiklik işareti, varsa ilgili NOTICE ve lisans kopyası. CEF BSD-3 bildirim ve isimle tanıtım sınırlarını uygula.|
|Servo, Stylo, WebRender, adblock-rust, GPU Browser|[MPL 2.0 SSS](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) kapsamında kapsanan dosyaları, değişiklikleri ve ilgili kaynak erişim yolunu sürümle arşivle. Ayrı dosyalı daha geniş eserde kapsama sınırını incele.|
|Lightpanda, BrowserOS|AGPLv3 metni. Karşılaştırma ortamında ayrı tut. Dağıtım ve değiştirilmiş sürümle ağ etkileşiminde [§13](https://github.com/lightpanda-io/browser/blob/7fb792dac05fdd6f5b40a568ce9b787177c18736/LICENSE#L540-L555) incelemesi olmadan bağlama, paketleme veya hizmete alma. Süreç ayırmak tek başına hukuki sonuç belirlemez.|
|Echo, Zed, Slint|[Echo bildirimi](https://github.com/GR0SST/Echo/blob/55c624dfda9e4d283a8bc3bb0e73338c87ef7201/LICENSE) orijinal kod ve görsel değişikliği veya yeniden dağıtım izni vermiyor. Kopyalama yok. GPUI paketinin Apache beyanını Zed’e genelleme. Slint GPL veya özel şartlar için açık seçim beklesin.|
|Filtreler|[EasyList](https://easylist.to/pages/licence.html) istisnalar dışında GPL-3.0-or-later veya CC-BY-SA-3.0+ seçeneği bildiriyor. Motor lisansından bağımsız. Kaynak, istisna, atıf, değişiklik, sürüm ve yeniden dağıtım şartlarını liste bazında kaydet. İlk sürümde kapalı.|
|Test paketleri, ikon ve fontlar|Test ortamıyla dağıtılan uygulamayı ayır. Alt test verileri ve üçüncü taraf iş yükleri dahil yeniden dağıtım hakkı ayrıca doğrulanmadan bundling yok. Sistem fontunu dosya olarak kopyalama.|

## Chromium ve ticari haklar

- [CEF](https://github.com/chromiumembedded/cef/blob/148aa70c7f1de07fdc916ca31cb74a3e94daa97b/LICENSE.txt) ve [Chromium](https://github.com/chromium/chromium/blob/b4c499b121c149a5250c4a370e6f9cba0890052a/LICENSE) kök koşullarına ek olarak seçilen gerçek arşivin üçüncü taraf bildirimleri, helper, locale, kaynak paketi, FFmpeg ve diğer native parçalarını incele. Chrome markası, logo, mağaza, [Sync ve OAuth](https://www.chromium.org/developers/how-tos/api-keys/) hakkı varsayma.
- [Chromium medya ayarları](https://www.chromium.org/audio-video/) codec bildirimlerini ve derlemeyi etkiler. H.264/AAC için ülke, dağıtım kanalı, OS decoder ve patent incelemesini teknik decode testinden ayrı tut. [Widevine](https://developers.google.com/widevine/drm/overview) anlaşma gerektirir. Sözleşme ve CDM dağıtım hakkı teyidi olmadan dahil etme.

## Paket kabulü ve güncelleme önerisi

1. **VERIFIED örnek kenarlar** · 03’teki N/O kayıtlarında scraper 0.29.0 → html5ever ^0.40.0, Servo 0.9.0 → Stylo ^0.25.0 ve seçimlik servo-media-gstreamer =0.9.0, reqwest 0.13.5 → rustls ^0.23.4, cef → cef-dll-sys ^158.1.1, rusqlite → libsqlite3-sys ^0.41.0. İstenen aralık, kullanılan sürümü kanıtlamaz.
2. **NOT RUN** · Her hedef ve özellik birleşiminde Cargo.lock, cargo metadata --locked, cargo tree -e features, duplicate ve build dependency raporu üret. Build script, proc-macro, git SHA, vendored kod ve ikili indirmeleri önceden incele. cargo-deny ve cargo-audit yanında native bileşen ve Chromium duyurularını izleyip SBOM’a SPDX kimliği, URL, SHA-256, sorumlu ve bildirim yolunu yaz.
3. [CEF dizini](https://cef-builds.spotifycdn.com/index.json) SHA-1 alanı tek başına köken kanıtı sayılmasın. Bağımsız güvenilir doğrulama, imza veya onaylı kaynak zinciri sağlanamıyorsa yayın durur. Kilitlenen arşivi izole CI’da doğrula. Yardımcı süreçleri de imzala ve paket sonrası sandbox, ABI, AX, TLS ve profil ayrımı testlerini yinele.
4. Güvenlik bildirimi için bir sorumlu ata. Kritik duyuruya 24 saatte değerlendirme önerisi. Güvenli sürüm yoksa ilgili motoru devre dışı bırak. İmzalı güncellemede monoton sürüm ve asgari güvenli sürüm denetimi yap. Geri dönüş yalnız güvenli, profil formatıyla uyumlu imzalı pakete. Kritik düzeltmeyi geri alan rollback reddedilir.
