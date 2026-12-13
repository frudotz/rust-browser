# Chrome’u sadeleştirmek mi, tarayıcı geliştirmek mi?
13 Aralık 2026 · Phase 0 mimari itirazı · **proposed**. Birincil araştırma Gemini 4 Neon (sağlayıcı yürütme bildirimi gemini-4-neon-high), deney ve kritik doğrulama Codex, kasa EVREN. [Deney raporu](../../benchmarks/challenge/results.md) · [CSV](../../benchmarks/challenge/summary.csv) · [protokol](../../benchmarks/challenge/README.md) · [önceki karar](05-architecture-options.md).

## Karar
**Günlük masaüstü kabuğunu RAM gerekçesiyle başlatma. Bağımsız ajan altyapısını önce doğrula.** İki öneri farklı kanıtlara dayanıyor.

- **MEASURED** Optimize Chrome, yerel üç sitenin 20 sekmeli kısa izinde eşlenmiş medyan %0,476 düşüş gösterdi. 1–100 sekmeli basit izde medyanlar −%0,66 ile +%0,50 arasında. Ayar değişikliği bu işlerde güvenilir bir tasarruf göstermedi. Günlük uzun kullanım açık.
- **INFERRED** Chrome'u sadeleştirmenin yetersiz kalması özel arayüzün hedefe erişeceği anlamına gelmez. 20 sekmede Chromium ana sürecinin tamamı ölçülen toplamın yaklaşık %11,7'si. GPU, renderer ve hizmetler sabitken UI değişikliğiyle %40'a varmak bu örnekte savunulamaz. Gerçek GPUI + CEF farkı ölçülmedi.
- **Öneri** Kişisel tarayıcıyı kullanıcının seçimine bırak. Ayrı Rust izin servisi, statik görevlerde kısıtlı HTTP ve gerektiğinde yeni profilli yönetilen Chromium ile E + F1 yolunu koru. Günlük sekmelere müdahale eden governor varsayılan ürün bağımlılığı olmasın. Önceki A hedefini koşulsuz sonraki adım sayma. Masaüstünde A ve F2 ancak görünür devir, kullanıcı kontrolü ve erişilebilirlik gereksinimleri daha düşük maliyetli yolda karşılanamazsa karşılaştırılsın.

## %80 kuralı
Hedefin karşılanan oranı = eşdeğer net kazanç / hedef. %50 × %80 = **%40**, %70 × %80 = **%56**. 20 sekmeli yerel izde %0,476 / %50 ≈ hedefin %0,95'i. Bu değer günlük ortalama değildir. Aday ürün henüz yok. Dolayısıyla iki gerçek ürünün tasarruf oranlarının birbirine oranı da hesaplanamaz.

Karar için [günlük ağırlıklar ve eşdeğerlik protokolü](resource-efficiency.md) geçerli. Fiziksel ayak izinin zaman integralini tüm yardımcı süreçlerle eşleştir. Düşük sekme ve yoğun kullanım dilimlerini açıkla. Aynı giriş ve çıktı, aynı filtre ve eklentiler, aynı korumalar ve yeniden açılış geçmeden başarı yazma. Bağımsız profil çiftleriyle %95 güven aralığı alt sınırı %40'a ulaşırsa sadeleştirme günlük kullanım için öncelik kazanır. %56 ileri eşiktir. Altında kalması başka bir mimariye otomatik onay vermez. Bir güvenlik ihlali, sessiz veri kaybı veya yönetilemeyen yama riski her puanı geçersiz kılar.

## Teknoloji karar matrisi
Performans hücreleri belirtilen koşulda MEASURED veya NOT RUN. Diğer sütunlar INFERRED. Maliyet düşük / orta / yüksek etiketleri küçük ekip için göreli. Sayısal puan eksik ölçümün yerini almıyor. AI sütunu güvenli ajan denetimine, bağımsızlık ürün yüzeyi ile dağıtım sorumluluğuna, portfolyo ise özgün mühendislik çıktısına bakar.

|Aday|Performans kanıtı|Uyum|Güvenlik ve veto|Geliştirme / bakım|AI|Bağımsızlık / portfolyo|Karar|
|---|---|---|---|---|---|---|---|
|Standart Chrome|20 basit sekme 763,60 MiB, HTTP 734,17|Referans|Paket güncellemesi Google'da, kişisel profil ajan dışında|Düşük / düşük|Ek broker gerekir|Düşük / düşük|Taban|
|Chrome Max + güvenli sadeleştirme|762,99 ve 732,23 MiB, uzun iz yok|Ön yükleme gecikmesi olası|Koruma tercihleri sabit. MDM uygulanmadı|Düşük / düşük|Aynı|Düşük / düşük|Geri alınabilir deney, hedef geçmedi|
|Ungoogled Chromium|NOT RUN|Google entegrasyonları ayrı test ister|Safe Browsing kapalı yapılandırma veto|Düşük / yüksek|CDP testi gerekir|Orta / düşük|Eşdeğer kıyastan çıkar|
|Brave|691,38 MiB basit 20 sekme, n=3|Shields site davranışını etkileyebilir|Aynı core, Safe Browsing tercihi açık, güncelleme ve koruma eşliği açık|Düşük / düşük-orta|Ayrı profil gerekir|Düşük / düşük|Keşif. Beş başarı ve eş filtre bekle|
|Thorium|NOT RUN|arm64 paket ayrı|İncelenen macOS sürümü M158. Güvenli yama eşliği kanıtlanmadı|Düşük / yüksek doğrulama|Belirsiz|Düşük / düşük|Beklet|
|Helium|NOT RUN|Uzantı ve filtre farkı|Safe Browsing kapalı yapılandırma veto|Düşük / yüksek doğrulama|Belirsiz|Orta / düşük|Eşdeğer kıyastan çıkar|
|Chrome + harici Rust governor ve ajan servisi|Yalnız yardımcı 1,17 MiB. Donma net −%0,56, daemon NOT RUN|Motor uyumu yüksek, arka plan değişir|Egress, izin ve oturum sınırı açık|Orta / orta|Yüksek potansiyel|Broker yüksek, UI düşük / yüksek|Broker önce, governor seçimlik deney|
|Rust + GPUI + CEF|NOT RUN. Ana süreç bütçesi aşağıda|Blink uyumu, Chrome ürün API'leri belirsiz|Helper sandbox, imza, yama ve lisans ekipte|Yüksek / yüksek|Yüksek|Kabuk yüksek, motor düşük / yüksek|RAM gerekçesiyle ertele|
|Servo, Blitz|NOT RUN|Hedef işlevler ayrı ayrı doğrulanmalı|Servo hedef sandbox engeli. Blitz belge odaklı|Yüksek / yüksek|Dar görevler|Yüksek / yüksek|Yalnız çevrimdışı deney|
|Adaptif statik + tam motor|NOT RUN. P0/P5 sentetik|JS gerektiren iş doğrudan Chromium|Fetch'e ayrı egress ve parser izolasyonu|Orta / orta|Yüksek|Yüksek / yüksek|Öncelikli ajan hipotezi|
|İki canlı render motoru|NOT RUN. İki sabit maliyet|Geçişte state ve tutarlılık sorunu|İki yama zinciri, taşıma yasak|Çok yüksek / çok yüksek|Belirsiz ek değer|Yüksek / yüksek|Net fayda kanıtına kadar kapalı|

[Önceki efor](13-roadmap-and-costs.md) ajan alpha 280–540 saat, native alpha ek 480–1000 saat. Bunlar teklif veya güncel ölçüm değildir. MV3 köprüsü ve sürekli iki motor taşıma eforu ayrıca tahmin edilmeli. En özgün portfolyo çıktısı izin kapsamı kanıtlanabilir, semantik fark üreten ve başarı başına maliyeti ölçen bir araç olabilir. Dağıtım bağımsızlığı hedeflenirse broker protokolü açık kalmalı, motor seçimi yetenek keşfiyle değişebilmeli.

## Hangi sadeleştirme güvenli?
Kaynak erişimi 13.12.2026. [Chrome Enterprise kataloğu](https://chromeenterprise.google/policies/), [159 tercih kodu](https://github.com/chromium/chromium/blob/159.0.8154.59/components/performance_manager/public/user_tuning/prefs.h#L26-L52) ve [NetworkPredictionOptions şeması](https://github.com/chromium/chromium/blob/159.0.8154.59/components/policy/resources/templates/policy_definitions/Miscellaneous/NetworkPredictionOptions.yaml#L14-L25). İstemci tercih değerleri ile MDM anahtarlarını karıştırma.

|Kontrol|Kullanım ve ayrım|
|---|---|
|[HighEfficiencyModeEnabled](https://chromeenterprise.google/policies/#HighEfficiencyModeEnabled), [MemorySaverModeSavings](https://chromeenterprise.google/policies/#MemorySaverModeSavings)|Maksimum düzey adayı. Deneyde geçici profil state ve aggressiveness 2 olarak geri okundu. Belirli sürede discard garantisi yok.|
|[TabDiscardingExceptions](https://chromeenterprise.google/policies/#TabDiscardingExceptions)|Çağrı, kritik iş, editör ve canlı veri sistemlerini koru. Liste tek başına kaydedilmemiş form tespiti sağlamaz.|
|[NetworkPredictionOptions](https://chromeenterprise.google/policies/#NetworkPredictionOptions)|2 tahmini ön bağlantı ve yüklemeyi azaltır. Gerçek gezinti gecikmesini ayrıca ölç. TLS denetimi korunur.|
|[BackgroundModeEnabled](https://chromeenterprise.google/policies/#BackgroundModeEnabled), [GenAiDefaultSettings](https://chromeenterprise.google/policies/#GenAiDefaultSettings)|OS ve sürüm desteğini chrome://policy üzerinden doğrula. Son pencere sonrası görevleri veya AI işlevini kaldırmak ayrı özellik kaybı koludur. Testte uygulanmadı.|
|Kullanılmayan eklentiler, bildirim, senkronizasyon, kullanıcı hizmetleri|Aynı yapılandırma karşılıklı korunur. İsteğe bağlı kapatma bağımsız A/B testi. Yönetim scripti veya sistem politikası kurulmadı.|

Tarayıcı ikilisini yamalamak, koruma listelerini, TLS doğrulamasını, sandbox'ı, site isolation'ı, otomatik güncellemeyi veya önemli web güvenlik kurallarını zayıflatmak kapsam dışı. GPU'yu kapatıp yükü CPU'ya taşımak başarı değil. [Tehdit modeli](08-threat-model.md) ve [tedarik kuralları](04-license-and-supply-chain.md) korunur.

### CDP, sekmeler ve reklam engelleme
[Chrome 136+](https://developer.chrome.com/blog/remote-debugging-port) nedeniyle günlük profil üzerinde debug servisi açma. Testte geçici profil ve pipe kullanıldı. [CDP Page.setWebLifecycleState](https://chromedevtools.github.io/devtools-protocol/tot/Page/#method-setWebLifecycleState) deneysel. [Freeze](https://developer.chrome.com/docs/web-platform/page-lifecycle-api) zamanlayıcıları durdurabilir, heap'in bırakılacağını garanti etmez. [chrome.tabs.discard](https://developer.chrome.com/docs/extensions/reference/api/tabs#method-discard) ve [uygulama kodu](https://github.com/chromium/chromium/blob/159.0.8154.59/chrome/browser/extensions/api/tabs/tabs_api.cc#L3113) sekmeyi yeniden yüklemeye dayalı farklı bir yol sunuyor. Testte bu API çağrılmadı. Önceki kapatma PoC'sinde 95/95 JS işareti kayboldu. Bunu discard sonucu sayma.

Kişisel kullanımda governor gerekirse dar MV3 adaptörü ve [Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) üzerinden yalnız izinli eklenti kimliğini kabul et. Ajan broker'ından ayrı kanal. Aktif sekme, ses, kamera, medya, aktarım, form, erişilebilirlik odağı ve bilinmeyen durum korunmalı. İşlem öncesi kirayı ve tab kimliğini yeniden kontrol et. Eklenti ve native host da toplam maliyete dahil. Deneyde sahte basınç ve sabit işaret kullanıldı, bu korumalar doğrulanmadı.

[Brave v1.101.63 ad_block_engine.cc](https://github.com/brave/brave-core/blob/c144fb58e523f3bc40fc4c79ab9b306fc0416063/components/brave_shields/content/browser/ad_block_engine.cc#L106-L119) ağ eşleştirme çağrısını ve [Rust filtre setini](https://github.com/brave/brave-core/blob/c144fb58e523f3bc40fc4c79ab9b306fc0416063/components/brave_shields/content/browser/ad_block_engine.cc#L258) gösteriyor. Chrome tarafında [declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) ve [uBOL](https://github.com/uBlockOrigin/uBOL-home) kıyas adayı. Aynı liste adı eşit ağ sonucu sağlamaz. Sabit liste hash'i, aynı izinli trafik kaydı, engellenen URL kümesi, korunan kritik DOM, site kırılma oranı ve filtre belleği birlikte karşılaştırılmalı. Reklamsız fixture'da Brave farkı adblock kazancı değildir. Aktif reklam filtresi A/B deneyi NOT RUN.

[Ungoogled 159.0.8154.58-1](https://github.com/ungoogled-software/ungoogled-chromium/blob/a0d83e70ad876025e7727266318c9e8d23b98a3b/flags.gn#L14) ve [Helium 0.23.1](https://github.com/imputnet/helium/blob/42bc6558925c5c9a07b01437bbdd6c7e577680b2/flags.gn#L9) kaynaklarında safe_browsing_mode=0. Paket özelinde koruma kanıtı olmadan veto. [Thorium macOS M158.0.8127.41](https://github.com/Alex313031/Thorium-MacOS/releases/tag/M158.0.8127.41) ile Chromium 159 arasında sürüm farkı var. Bu tek başına belirli bir güvenlik açığı kanıtı değil. [Servo sandbox kaynağı](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/servo.rs#L1539-L1568) ve [motor matrisi](06-engine-capability-matrix.md) önceki veto koşullarını koruyor.

## Rust kabuğunun sınırı ve ikinci motorun maliyeti
**MEASURED** Chrome 159 testinde sekmelere özgü trace işaretleri ve CDP süreç türleriyle ayrıştırılmış [ham süreçler](../../benchmarks/challenge/raw/) kullanıldı. **MODELED** Yalnız ana süreçten çıkarılan UI maliyeti U, yeni Rust ve GPUI maliyeti R, köprü ve ek yüzeyler K ise net kazanç U − R − K. Aynı motorun diğer süreçlerini sabit tut. U'yu ana sürecin tamamı, R ve K'yı sıfır kabul etmek bile 1, 20, 100 sekmede sırasıyla yaklaşık %19,1, %11,7, %7,3 verir (bileşen ve toplam medyanlarının oranı). Ana sürecin tamamını çıkarmak mümkün değildir. Bu sınır yalnız ölçülen headless düzen ve bu süreç varsayımı içindir. Gerçek headed UI maliyeti, UI'ye bağlı başka süreçler ve GPUI + CEF farkı **NOT RUN**. 20 sekmede %40 için 305,44 MiB geri kazanmak gerekirdi. Browser süreci 89,64 MiB. Geri kalan en az 215,80 MiB başka yerden gelmeli.

**MEASURED** [İkinci tarayıcı](../../benchmarks/challenge/second.csv) testi, ayarlar sayfası açılmadan 20 sekmeli ilk süreç ağacına bir ayrı profilli, tek sayfalı Chromium ekledi. Beş çiftte toplam medyan 649,20 → 927,59 MiB. Eşlenmiş artış 278,47 MiB (%42,88). İkinci ağacın kendisi 298,87 MiB. İlk süreç de zamanla küçüldüğü için farkları ayır. Bu kontrol ayrı süreç ve bir sayfanın ortak maliyetini ölçüyor. Tek profilde 21 belge kontrolüne karşı [eşlenmiş fark](../../benchmarks/challenge/shared.csv) +246,92 MiB. İkinci görünür hedef ve profil izolasyonu da bu farka dahildir. Kullanıcı ve ajan profillerini birleştirme. Gereksiz eşzamanlılığı azalt. Servo veya CEF ikinci motor maliyeti bu sayı değildir.

**MODELED** Hafif motorun ek tabanı F, çift cache C, IPC yüzeyleri K ve taşınan sayfa başına net düşüş d ise başa baş için n × d ≥ F+C+K gerekir. d ≤ 0 ise geçiş gerekçesi yok. Örnek duyarlılık hesabında F+C+K 150 MiB ve d 10 MiB olursa 15 belge, 300 MiB ve 5 MiB olursa 60 belge gerekir. Bunlar ölçülmüş Servo parametreleri değil. Başarısız fallback'te geri bırakılmayan başlangıç belleği ve çift yükleme de eklenir. Profil, çerez ve form motorlar arasında kopyalanmamalı. Statik okuma yolu açıkça izinli ve yeterli görevlerde tam motoru hiç başlatmamalı. Doğruluk sağlanmazsa partial ve yeni izin gerekir.

[CEF 8900448 rendering sözleşmesi](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_render_handler.h#L135-L175) ile [native yüzey seçeneği](06-engine-capability-matrix.md) ayrıdır. BGRA8 ham yüzey için W × H × 4 bayt. Ekstra iki/üç tam tampon ve 60 Hz tek tam kopya varsayımında aşağıdaki bütçe çıkar.

|Fiziksel çözünürlük|Bir yüzey MiB|İki / üç MiB|60 Hz veri yükü GiB/s|
|---|---:|---:|---:|
|1280×800|3,91|7,81 / 11,72|0,23|
|2560×1600|15,63|31,25 / 46,88|0,92|
|3840×2160|31,64|63,28 / 94,92|1,85|

Bir okuma ve bir yazma bellek veri yolunda yaklaşık iki kat trafik oluşturabilir. Bunlar boyut hesabı, gerçek OSR ölçümü değil. Dirty rect, paylaşımlı handle, hizalama, sıkıştırma ve compositor davranışı sonucu değiştirir. GPU süreç footprint'ine tekrar ekleme. IPC'de 64 KiB × 16 bekleyen mesaj × 2 kopya = 2 MiB/oturum örneği. Paylaşılan bellek veya backpressure ile değişir. Gerçek tampon sayısı için Metal ve Windows ETW izleri gerekir.

## Bağımsız itiraz ve sonuç kaydı
Gemini ön çalışması 17316de yerel kontrol noktasında saklandı. Kod ve belge önerilerinden motor değiştirmeden maliyeti sınama, E + F1, MV3 ayrımı ve native child önceliği korundu. Önceki PID sırası ve en büyük alt süreç üzerinden UI/GPU çıkarımı güvenilir değil. Yeni sınıflama ölçüm anındaki süreç türü ve iz işaretine dayanıyor. Ölçülmemiş %40–65 günlük kazanç, %88–95 statik görev kazancı, sabit GPUI/Servo bütçesi ve otomatik iki kat bakım maliyeti tahminleri karar kanıtından çıkarıldı. Sayısal aday sıralaması güvenlik veto ve kanıt durumuna göre değiştirildi.

|Kontrol|Durum ve kalan iş|
|---|---|
|B-01 güvenli sadeleştirme|Kısmi. İki Chrome kolu ve yerel site tekrarı tamam. Tam Enterprise ve headed iz açık.|
|B-02 Memory Saver|Ayar doğrulandı. Uzun süre, bellek baskısı ve gerçek geri dönüş açık.|
|B-03 reklam|Kaynak incelendi. Sabit filtreli eş trafik deneyi açık.|
|B-04 Rust governor|Yardımcı süreç ölçüldü. Native Messaging, tam daemon ve gerçek pressure açık.|
|B-05 freeze / discard|11 kısa deney. Timer duruyor. Bellek ve CPU sıralamaya duyarlı. Gerçek discard açık.|
|B-06 statik yol|İkinci Chromium maliyeti ölçüldü. Eş görevde parser + fallback ve Playwright maliyeti açık.|
|B-07 GPUI + CEF|NOT RUN. Aynı sürümde headed ve native karşılaştırma gerekli.|
|B-08 OSR|Yüzey hesabı var, gerçek kopya ve frametime açık.|
|B-09 fork|Brave n=3. Diğerleri veto veya beklemede.|
|B-10 süreç atfı|Yeni 159 ölçümlerinde rol ve frame doğrulandı. 158 ham verisine geriye dönük güvenilir PID etiketi konamaz.|

**Sonraki karar kapısı** İlk olarak headed Chrome ile aynı ağ replay'inde varsayılan, yalnız preload kapalı, yalnız maksimum ve birlikte dört kolu ayrı ölç. Korumalı canlı veriyi ve debugger bağlı olmayan uzun izleri ekle. Brave'de güncelleme izin akışı kullanıcı kararını gerektirirse testi ayrı laboratuvara taşı. Ardından yönetilen ajan hizmetinin statik ve dinamik görev toplam maliyeti, çıkış denetimi ve görev başarısı doğrulansın. Üretim geliştirmesi ve Phase 0.1 başlatılmadı.
