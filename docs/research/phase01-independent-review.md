# Phase 0.1 bağımsız mühendislik incelemesi

**Karar — Phase 0.2’ye devam, Phase 1 üretim koduna geçiş beklemeli.** K1’in bellek kazancı gerçek ve yeniden yükleme gerektiriyor. E3’ün eşdeğerliği, K2’nin gizliliği ve CEF’in bellek iadesi henüz gösterilmedi. Günlük %50 ve ileri %70 hedefleri açık. E2 ve E3 sonuçları evrensel bir Class E üst sınırı da vermiyor.

[Yaşam döngüsü](phase01-renderer-and-lifecycle.md), [motorlar](phase01-engines-and-gpui-cef.md), [ortak çekirdek](phase01-modular-core.md) ve [protokolü](../../benchmarks/phase01/README.md) betikler ve PoC ile karşılaştırdım. Sekiz JSON ile ek headless profili okudum. Tekrarları yeniden hesapladım ve simülasyonu bellekte yineledim. Yeni tarayıcı deneyi yapmadım. Dış kaynak sürümleri, ikili imzaları ve arşivlenmemiş gözlemler bu denetimde doğrulanmadı.

## BLOCKER — Güvenlik ve veri kaybı

- **K2 sırları dışlamıyor.** [Yakalama kodu](../../benchmarks/phase01/lifecycle_lab.mjs) alan türüne göre yalnızca `password` ve `hidden` girdilerini atlıyor. Tam URL, başlık, kimlikli metin alanları ve düzenlenebilir içerik belirteç, OTP veya özel veri taşıyabilir. Test sayfasında parola ya da gizli alan dahi yok. URL ile eşleme aynı adresli sekmeleri ayıramaz. Varsayılanı kapalı tutun. İzinli alanları oturum, sekme, köken ve belge sürümüne bağlayın. Yeniden yönlendirme veya belge değişiminde enjeksiyonu reddedin. Şifreli saklama, süreli silme ve sahte sırların kayıt, önizleme ve geri yüklemeye sızmadığı testler gerekli.
- **Güvenlik eşliği açık.** WP2’de 20 ayrı üst belge PID’si gözleniyor. E3 yalnızca beş kökeni dörder kez açıyor, OAC başlığını göndermiyor ve toplam süreç sayıyor. BrowsingInstance, köken ve süreç bire bir eşlenemez. Farklı site iframe’leri, aynı sitede farklı kökenler, bağımsız pencereler ve COOP/OAC altında süreç eşlemesini ve durum korunmasını sınayın. Chrome’da iki CLI kolu Safe Browsing tercihini diskten okuyor. WP3 ve CEF’te etkin koruma, sandbox kapsamı ve TLS reddi için çalışma zamanı kanıtı yok.
- **CEF ve Servo kanıtları farklı güçte.** [Helper](../../poc/gpui-cef/cef_host/helper.mm) başlatma hatasında 101 döndürüyor, ana süreçte `no_sandbox=0`. [Ölçücü](../../poc/gpui-cef/cef_host/build_and_bench.py) komut satırlarını tarıyor fakat `sandbox_enabled=True` sabit. Seatbelt sembolik bağ reddinin ham günlüğü yok. İmzalı macOS arm64 ve Windows x64 paketlerinde süreç rolü bazında kısıtları ve olumsuz testleri kaydedin. [Servo](../../benchmarks/phase01/servo_results.json) için `-M -S` panik metni macOS ARM64 vetosunu destekliyor. Windows yalnızca mesajda geçiyor. Yerel URL kullanımı dış trafik engelini kanıtlamıyor.

## MAJOR — CEF kapatma deneyi raporun sonucuyla çelişiyor

[20 görünüm, üç tekrar](../../benchmarks/phase01/cef158_alloy_results.json) için kapatma isteğinden 3,5 sn sonra toplam medyan **1.300,223 → 1.302,864 MiB**, GPU **341,486 → 347,751 MiB**. Her tekrarda **22 → 22 renderer** kaldı. [Host](../../poc/gpui-cef/cef_host/main.mm) `CEF_EVICTED` olayını çağrılar bitince yazıyor. Ölçücü 19 ayrı `on_before_close` onayı beklemiyor. Ölçüm penceresinde %100 iade gerçekleşmedi. Kalıcı sızıntı olup olmadığı açık.

20 görünümde Chrome’a göre +%59,1 aritmetik olarak doğru. GPU farkının tamamını gizlemeye bağlayacak kontrollü deney yok. Chrome’da ek boş hedef ve CDP var. CEF yükleme sayacı benzersiz başarılı belgeleri doğrulamıyor. 1/5/10 sekmedeki yaklaşık 309/457/554 MiB [headless Chromium 159](../../benchmarks/challenge/results.md) ile örtüşüyor. Eşlenmiş headed 158 tabanı eksik. GPUI 30,876 + CEF 246,415 = **277,291 MiB** iki ayrı programın toplamı. [GPUI kabuğunda](../../poc/gpui-cef/src/main.rs) CEF alanı ve güvenlik göstergesi sabit metin.

## MAJOR — İşlev sınıfları ve sayısal denetim

[WP3](../../benchmarks/phase01/lifecycle_results.json) için her tekrarda `100 × (1 − sonuç / taban)` hesaplayıp beş oranın medyanını aldım. Tablodaki MiB değerleri ayrı medyanlardır.

|Kol|Toplam MiB|Toplam / renderer tasarrufu|Kanıt sınırı|
|---|---:|---:|---|
|E1|814,76 → 807,20|%0,93 / %0,08|Tek başına uyanma ölçülmedi|
|E2|814,76 → 769,88|%5,62 / %6,66|E1 sonrasında, sabit sıra ve tarayıcı genelinde basınç|
|E3|813,73 → 533,94|%34,60 / %46,76|27 → 12 renderer, durum testi yok|
|K1a|817,45 → 423,08|%48,32 / %56,20|15/19 tahliye, dört editör URL türüyle atlandı|
|K1b|817,45 → 341,58|%58,26 / %69,67|19/19 tahliye, dokuz renderer kaldı|

- **E adayları.** Sadece E2 sonunda her tekrarda 19/19 JS işareti ve 4/4 `notes` doğrulanıyor. Kaydırma sayacı çıktıya yazılmıyor. 0,51/0,97 ms CDP etkinleştirme ve sorgu süreleri. Etkileşime hazır olma, medya ve görev sürekliliği açık. E2-X için ayrı hata izi yok. Yıkıcı çağrı yasak kalmalı. E3’ün paylaşımında ortak çökme ve gecikme etkisi de ölçülmeli.
- **K1/K-Hibrit.** 2.672 B, 19 kaydın JSON boyutu. Snapshot Node sürecinde, Chrome toplamının dışında. K2 aynı K1b örneğini kullanıyor. Her tekrarda aynı beş sekme açıldı. JS işareti 0/25, yerel taslak 0/5, enjeksiyon sonrası `notes` 5/5. Sadece iki sekmede pozitif kaydırma var, önceki değerlerle tam karşılaştırma yok. %100 genel geri yükleme çıkarılamaz. Enjeksiyon aralığı **0,31–1,80 ms**.
- **Gecikme.** K1 p50 2.806 ms, beş koşunun p95 medyanı 3.042,4 ms, 25 gözlemin en yakın sıra p95’i **3.145,5 ms**. MV3 yoklaması ve koşullu `reload` var. Odak, yeniden yükleme tetiklenmesi ve zaman aşımı kaydedilmedi. Gecikmenin nedeni ayrıştırılamıyor.
- **K-Okuyucu.** [Çift motor](../../benchmarks/phase01/dual_engine_results.json) medyanları tutuyor. Chrome 865,20 MiB, okuyucu + Chrome 609,85 MiB (%29,51), yalnız okuyucu 31,92 / 607,84 MiB (%94,75). [Okuyucu](../../poc/gpui-cef/src/bin/static_reader.rs) etiketleri metin aramasıyla tür sırasına topluyor. İlk 24 blok bu belgede yalnızca başlıklar. Görseller, tablolar, kaydırma ve sekme geçişi yok. Tam makale, html5ever, 0,09 MiB marjinal maliyet ve iki sekmede başa baş iddiaları desteklenmiyor.
- **Servo karma kolu.** 939,23 MiB ve −%8,56 doğru, iş yükü 1+8 belge. 376,4 + 577,9 = 954,3 MiB. 577,9 diğer kolun ölçümü. Servo ile eşzamanlı Chrome değeri ikinci tekrarda 562,947 MiB. Tek noktadan başa baş eşiği dışlanamaz.

## MAJOR — Ölçüm ve model sınırları

- [Bekleme](../../benchmarks/phase01/sustained_dwell.json) ortalamaları 572,398 / 451,182 / 353,695 MiB doğru. %46,45 son Stock örneğini Governor ortalamasıyla kıyaslıyor. Aynı 35–120 sn penceresinde **566,95 → 311,64 MiB (%45,03)**, tüm seride %38,21. Tek koşu, başlangıçta 118 MiB fark, farklı ağ ayarı ve yalnız Governor’da uzantıya CDP bağlantısı var. CLI kollarında hazır sekme ve tahliye olayları sayılmadı. 120 sn iki saatlik eşiği sınamıyor. Çıkan PID’lerle CPU sayacı 30. saniyede 272,3 ms geriliyor. **%29,8 CPU kazancı geçersiz.**
- [Profil](../../benchmarks/phase01/renderer_profile_headed.json) ve [headless](../../benchmarks/phase01/renderer_profile_headless.json) toplamları 1.308,29 ve 1.281,26 MiB. Her ikisinde yaklaşık 177,2 MiB TracingService var. +27,03 MiB tüm ağacın farkı. GPU `rusage` 181,05 ve sonraki `footprint` 131,64 MiB farklı anlara ait. Mach etiketleri tek başına alt sistem sahipliğini kanıtlamıyor. K1b’de sekiz sürecin ~146 MiB Chrome bileşeni olduğu da eşlenmemiş.
- [Simülasyonun](../../benchmarks/phase01/predictive_sim.py) beş tohum ortalamaları [15 satırla](../../benchmarks/phase01/predictive_sim.json) uyuşuyor. Yanlış tahliye yüzdesi tüm geri yüklemelerin üretilen olaylara oranı, aynı sekme seçimleri paydada. Parantezler ≤600 sn içindeki sayılar. %68,77 azalma yalnız 50 sekmede 57 → 17,8 sayısı için geçerli. Skor `total_dwell` kullanmıyor. Sabit ek bellek, tahliyede sıfır renderer maliyeti ve tek tip %6,66 kazanç varsayılıyor. E3, K2 ve okuyucu kazançları toplanamaz.

## MINOR — Düzeltmeler ve yeniden üretim

- K1a GPU medyanları **111,267 → 49,751 MiB**, eşlenmiş düşüş %55,29. Taban renderer 580,598 MiB. [GPUI](../../benchmarks/phase01/gpui_shell_results.json) açılışı beş koşunun medyanında 45,11 ms, ilk koşu hariç **44,22 ms**. Servo bellek medyanları ve makalede CEF’e göre +%52,6 uyumlu.
- [Minimal belge](../../benchmarks/phase01/webapp_server.py) 0 numaralı örnekte 271 bayt ve JS içeriyor. 22,62 MiB ortalamasına aktif sekme dahil, gizli üçlü 22,56 MiB. README’ye tam komutları, `HEADED=1`, `DWELL_SEC=120`, GPUI ölçücüsünü ve ikili doğrulama kayıtlarını ekleyin. Servo betiklerindeki genel `pkill` yerine yalnız başlatılan süreçleri kapatın.

## Phase 0.2 çıkış koşulları

1. **Çekirdek sınırı.** Modüler ayrım makul. Cargo bağımlılığı adaptörlerden `rb-engine-api` ve `rb-core` yönüne akmalı. Somut motoru uygulama seçmeli. CDP, MV3 ve CEF için desteklenen işlemleri, kapsamı ve desteklenmeyen durumda güvenli reddi sözleşme testleriyle sabitleyin.
2. **Yetki ve kaynaklar.** [Tehdit modelindeki](08-threat-model.md) ayrı ayrıştırıcı sürecini, kimlik doğrulamalı IPC’yi, oturum yalıtımını, yönlendirme ve alt kaynaklar dahil ortak ağ denetimini sınayın. Beşten fazla korumalı sekmede yeni işi bekletin. Tahliye öncesi korumayı tekrar denetleyin. İptal, çökme, eşzamanlı geri yükleme ve profil temizliğini test edin.
3. **Bütünleşik deney.** GPUI ve CEF’i aynı ana süreçte çalıştırın. Olay döngüsünü, FFI nesne ömrünü ve kapanış sırasını sınayın. 1/3/5 canlı görünümde tekrarlı açma-kapama, kapanış onayı, PID ve GPU belleğinin kararlı düzeyi kaydedilsin. Odak içi tıklamadan etkileşime ek p95 ≤500 ms hedefini yerel, önbellekli ve ağ koşullarında ayrı sınayın. Planlanan reklam filtresi A/B çalışması açık.
4. **Kabul.** E ve K sınıflarını ayrı tutun. [Kaynak şartnamesine](resource-efficiency.md) göre dengeli sırada eşlenmiş günlük izler, tüm süreç maliyetleri, kritik kayıp sıfır ve %95 güven aralığı alt sınırı ≥%50 olmadan günlük hedefi doğrulanmış saymayın.
