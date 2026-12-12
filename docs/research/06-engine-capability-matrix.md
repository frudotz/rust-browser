# 06 · Motor yetenekleri ve günlük kullanım

13 Aralık 2026 · VERIFIED kaynak kodu ve dağıtım dizini. Tüm yerel işlev, performans ve izolasyon sonuçları bu belgede NOT RUN. “API” ilgili giriş noktasının varlığını, “?” tüketici ürününde özelliğin kanıtlanmadığını, “kapalı” önerilen kapsamı gösterir. Hedefler macOS arm64 ve Windows x64, her biri ayrı kabul gerektirir.

## Sürüm eşlemesi

[CEF dağıtım dizini](https://cef-builds.spotifycdn.com/index.json) stable satırında [cef 158.1.1+158.0.7](https://crates.io/api/v1/crates/cef/158.1.1+158.0.7) için eşleştirilecek aday **158.0.7+g8900448+chromium-158.0.8127.108**. Bu bir güncellik veya güvenlik onayı değildir. [CEF ana dalı](https://github.com/chromiumembedded/cef/blob/148aa70c7f1de07fdc916ca31cb74a3e94daa97b/CHROMIUM_BUILD_COMPATIBILITY.txt) farklı bir Chromium 160.0.8195.0 istiyor. Aşağıdaki CEF bağlantıları kararlı 8900448’e sabit. [cef-rs özellikleri](https://github.com/tauri-apps/cef-rs/blob/6c4b3df07387a600a2dc77e0a8cf2f4c87cdcb46/cef/Cargo.toml#L16-L32) sandbox’ı varsayılan, hızlandırılmış OSR’ı seçimlik işaretliyor.

|Dizin anahtarı|Minimal arşiv B|Standard arşiv B|
|---|---:|---:|
|macosarm64|140860980|317346151|
|windows64|181219954|371287712|

Bunlar sıkıştırılmış arşiv baytları. Kurulu disk, indirme sırasında kullanılan geçici alan, imza veya RAM ölçülmedi.

## Mimari sınırlar · INFERRED

|Yol|Belge / JS / görsel|Kontrol|En önemli koşul|
|---|---|---|---|
|Rust HTTP + html5ever|Yanıt HTML’i / yok / yok|Kendi parser API’si|Kodlama, redirect ve çıktı bütünlüğü. Form, SPA veya layout için açık yetersizlik|
|Harici Chromium|Blink / V8 / headed veya headless|Native CDP, Playwright ayrı baseline|Ayrı süreç ve geçici profil, sürüm ve kanal sabitleme, ağda açık port yok|
|CEF|Chromium içerik katmanı, child veya OSR|[Native DevTools mesajı ve gözlemci](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_browser.h#L617-L661)|Tarayıcı düzeyi tüm CDP hedefleri ve Playwright eşliği ?|
|Chromium fork|Geniş kaynak kontrolü|CDP ve özel değişiklikler|Yama gecikmesi, derleme ve yayın yükü, özel servis hakları|
|Sistem WebView|OS/runtime sürümüne bağlı|Platform adaptörleri, ortak CDP ?|İki OS’te aynı snapshot ve izin semantiği doğrulanmalı|
|Servo|[WebViewBuilder](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/lib.rs#L18-L34), [load ve async JS](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/webview.rs#L537-L758), WebRender|Embedder, CDP eşliği ?|İki hedefte de yerleşik sandbox engeli|
|Blitz, Stylo, Taffy|Belge, CSS ve yerleşim bileşenleri|Tam gezinti sözleşmesi ?|Bağımsız JS VM eklemek DOM, ağ ve güvenlik modelini sağlamaz|
|Lightpanda, OxiBrowser, Moli|Ayrı headless uygulamalar|Oxi ve Moli’de CDP modülü, protokol kapsamı ?, Lightpanda bağımsız görev testi yok|Sandbox, AX, screenshot, iframe/shadow DOM ve gerçek görev doğruluğu ?|
|Servo Agent|Servo’ya bağımlı|WebDriver üstü MCP, [manifest](https://github.com/parker-brown-family/servo-agent/blob/9aeb71559d010db972bf01975ae557c0dc025b01/pyproject.toml)|Ayrı güvenlik sınırı sayılmaz|

[Kaynak envanteri](03-upstream-inventory.md) alternatiflerin sürüm ve kanıt seviyelerini verir. **Servo NO-GO** — [create_sandbox](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/servo.rs#L1539-L1568) Windows veya aarch64 için panic dalına girer. [Manifest](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/Cargo.toml#L85-L90) multiprocess derleme seçeneğine ek çalışma zamanı ayarları ister. GStreamer da seçimlik. Bu bulgu incelenen commit içindir. P3 yalnız izole, ağsız, sentetik fixture. Günlük gezinme veya güvenilmeyen içerik için yeni kanıt şart.

## CEF kabul sırası

1. **P1** · [Windows Rust örneği](https://github.com/tauri-apps/cef-rs/blob/6c4b3df07387a600a2dc77e0a8cf2f4c87cdcb46/examples/cefsimple/src/main.rs#L24-L27) sandbox için bootstrap.exe veya bootstrapc.exe istiyor. [Win başlatma](https://github.com/chromiumembedded/cef/blob/8900448/tests/cefsimple/cefsimple_win.cc#L35-L52) ve [Mac başlatma](https://github.com/chromiumembedded/cef/blob/8900448/tests/cefsimple/cefsimple_mac.mm#L130-L170) örneklerinde eksik yapılandırma korumayı kapatabiliyor. Ürün bu durumda başlamamalı. İmzalı helper, renderer süreç ağacı ve OS kısıtları doğrulanmadan dış URL açma.
2. **P2** · [Mac](https://github.com/chromiumembedded/cef/blob/8900448/include/internal/cef_mac.h#L90-L112) ve [Windows](https://github.com/chromiumembedded/cef/blob/8900448/include/internal/cef_win.h#L92-L132) SetAsChild ile başla. Overlay, clipping, iki monitörde ölçek geçişi ve focus sorunlarında OSR’ı ayrı ölç. [OnPaint ve OnAcceleratedPaint](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_render_handler.h#L135-L175) CPU tamponu ile IOSurface/D3D paylaşımlı yüzeyleri ayırır. Handle callback dışında tutulmaz, kendi texture’ına kopya bütçelenir. GPU Browser’ın Servo yolu burada sıfır kopya kanıtı vermez.
3. **Ürün kabuğu** · Adres, sekme, ileri/geri/yenileme, kalıcı geçmiş, favori, kısayol, kaynak sayacı ve çökme kurtarma kabuk testleri gerektirir. [RequestContext](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_request_context.h#L94-L144) depolama paylaşabilen kurucu içerir. Her güven alanına ayrı süreç ve dizin, popup kalıtımı ve silme testi. [TLS ve renderer olayları](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_request_handler.h#L175-L280) ile sertifika hatasında dur, çöken formu yeniden gönderme. [İndirme](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_download_handler.h#L108-L145) açık hedef onayı ister. [AX](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_browser.h#L999-L1015) OSR’da platform nesneleri için embedder işi bırakır. VoiceOver, Narrator, IME ve klavye sırası geçmeden masaüstü kabul edilmez.

## Chrome ürün özellikleri ayrı kabul edilir

|İşlev|CEF durum|İki hedefte ayrı geçiş testi|
|---|---|---|
|MV3|? kapalı|Yerel test eklentisinde izinler, worker uyanması, content script ve kaldırma. Mağaza ve [identity erişimi](https://www.chromium.org/developers/how-tos/api-keys/) ayrı|
|Widevine / DRM|? kapalı|Hak ve CDM dağıtım teyidinden sonra izinli EME test içeriği|
|Codec|?|WebM/VP9/Opus ve MP4/H.264/AAC ayrı decode, ses, seek, GPU ve CPU|
|WebRTC|[İzin API’si](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_permission_handler.h#L92-L130)|Sentetik kamera ve ses, loopback görüşme, reddetme, izin iptali|
|Passkeys|?|Yerel WebAuthn test RP, sanal doğrulayıcı, ardından OS diyaloğu ve iptal|
|Chrome Sync|[OAuth kısıtlı](https://www.chromium.org/developers/how-tos/api-keys/), kapalı|Yerel profil devamlılığı test edilir, Google oturumu vaat edilmez|
|PDF|[PrintToPDF API](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_browser.h#L540-L550), viewer ?|Yazdırma ve gömülü görüntüleyici ayrı. Arama, erişilebilirlik, indirme izni|
|Ekran paylaşımı|?|OS seçici, tek pencere, reddetme, paylaşımı durdurma ve görünür gösterge|

HTTP yolunda bu ürün işlevleri kapsam dışı. Diğer motorların her satırı açık kanıt gelene kadar desteklenmiyor kabul edilir. Motor değişiminde yalnız izinli, tekrar güvenli okuma yeni profilde başlatılır. Çerez, localStorage, IndexedDB, izin veya form otomatik taşınmaz. Kimlik ya da belge değişiminde işlemi durdur ve eski öğe referanslarını geçersiz kıl.
