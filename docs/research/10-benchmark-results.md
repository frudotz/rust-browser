# Deney sonuçları · 13 Aralık 2026
[Protokol](09-benchmark-methodology.md) · [ham dizin](../../benchmarks/raw/) · [54 hücre, p50/p95 ve varyans](../../benchmarks/summary.csv) · [API](../../poc/api/raw.json)

## MEASURED · Chrome 158.0.8127.108 headless, macOS arm64
45 geçici profil × 6 basamak. 270/270 kayıt şema, içerik sayımı, basınç ve sürüm denetiminden geçti. Bu oran görev başarısı değildir. Her hücre beş profilin son örnek medyanı MiB. Gerçek yaşam ve aday ürün karşılaştırması yok.

|İçerik sekmesi|1|5|10|20|50|100|
|---|---:|---:|---:|---:|---:|---:|
|active|300.6|402.5|528.1|726.8|1346.6|2379.8|
|agent|300.9|394.1|520.2|724.5|1341.0|2377.9|
|background|308.6|426.5|559.7|785.3|1406.4|2465.5|
|game|306.4|416.1|553.4|784.9|1504.4|2698.3|
|js|296.2|401.8|515.3|740.6|1368.6|2442.1|
|media|300.9|409.7|544.4|784.2|1495.6|2673.0|
|saver0|309.4|396.8|532.0|731.9|1346.7|2391.6|
|saver2|313.4|407.8|535.0|733.6|1351.9|2387.3|
|webgl|305.4|415.2|557.0|789.8|1507.1|2694.7|

100 sekmede aktif basamakta yükleme sonrası pencerenin CPU zamanı 645,342 ms, disk okuma/yazma 0 / 999424 B, medyan yeni sekme hazırlığı 35,153 ms, açık sekmeyi etkinleştirme 7,001 ms. Bunlar ayrı medyanlar. 40/270 basamakta iki sayaç arasında en az bir PID kayboldu. CPU ve I/O eksik olabilir. En düşük pressure sorgusu %28. game gerçek oyun modu, agent AI modeli, media codec performansı olarak yorumlanamaz. saver0 ve saver2 için 100 sekmede 2391,626 ve 2387,344 MiB. Ayar geri okundu, gözlem aralığı etkisini değerlendirmeye yetmez.

### İşlev kaybı · MEASURED
İlk [kapatma](../../benchmarks/raw/hibernate.jsonl) deneyi 731,726 → 319,233 MiB, eşlenmiş medyan düşüş %56,373. Sadece bir kopya açıldı. [İkinci deneyde](../../benchmarks/raw/restore.jsonl) 20 ayrı belgeden 19'u kapatılınca 735,382 → 320,873 MiB, beş eşlenmiş oranın medyanı %56,059. Tümünü yeniden açınca 729,991 MiB. 19 yüklemenin toplamı p50 646,083 ms, p95 684,254 ms. Tek belge p50 33,854 ve p95 37,559 ms, ağ yok. 95/95 metin aynı kaldı, **95/95 geçici JS işareti kayboldu**. Bu yöntem günlük hedefin kanıtı olamaz. Canlı durumda kalan bellek farkı gürültüden ayrıştırılmadı.

### İzole PoC'ler
|PoC|Durum ve beş tekrarlı gözlem|Kanıt sınırı|
|---|---|---|
|P0|MEASURED 5/5, p50 22,456 ms p95 23,061 ms|20 ms timeout dahil 9 alanlı socketpair|
|P1|NOT RUN|Rust/Cargo ve doğrulanmış imzalı CEF paketi yok|
|P2|NOT RUN|P1, GPUI ve iki platform input deneyi eksik|
|P3|NOT RUN|Rust ortamı yok, hedef sandbox engeli açık|
|P4|MEASURED 5/5, 115,766 / 133,139 ms|Codex keşfi ve ayrı sentetik istemci. Gerçek tarayıcı eylemi yok|
|P5|MEASURED 5/5, 0,467 / 0,685 ms|Mock fallback ve izinli yeniden okuma|
|P6|MEASURED 5/5, 0,231 / 0,252 ms|İki tam cevap 358 B, ilk+fark 197 B, sayfalı tek belge 294 B. Token değil|
|P7|MEASURED 20/20 toplu koşu|3 işçi tavanı, ayrı geçici dizinler ve 4 MiB tampon. OS güvenlik sınırı ve bellek kotası kanıtlanmadı|

[P7 kodu](../../poc/resource/admission.py) · [ham sonuç](../../benchmarks/raw/queue.jsonl). 1/5/10/20 işte p50 sırasıyla 80,656 / 141,032 / 259,312 / 451,436 ms ve p95 85,294 / 148,250 / 274,048 / 465,365 ms. Varyans 30,791 / 91,928 / 196,030 / 579,621 ms². Her grupta bir iptal ve bir kontrollü çökmeden sonra yeni işlem. İlk başarısız [modül adı çakışması](../../benchmarks/raw/queue-failed.txt) korundu.

**NOT RUN** Chromium ayrı binary, Brave, Edge ve Firefox yerel kurulumları bulunmadı. Safari 27.2 için [WebDriver](https://developer.apple.com/documentation/webkit/about-webdriver-for-safari) otomasyon izni ve ayrı laboratuvar doğrulanmadı. Kalıcı ayar değişmedi. Headed, uzun süre, gerçek oyun, eşzamanlı model, WPT, kamu siteleri, harici havuzlar, Windows/Linux, enerji, GPU belleği, gerçek ağ baytı, gerçek tepe, sürekli RAM, tokenizer ve ürüne karşı tasarruf ölçülmedi. Geniş matris açık.

### P6b · İnceleme sonrasında tamamlanan yerel sayım
İlk P6 sırasında tokenizer bulunmuyordu. [o200k_base deneyi](../../poc/api/README.md) sonradan yapıldı. [Beş deterministik kayıt](../../poc/api/tokens.json) için şema ve istekler dahil iki tam çıktı 429, tam + fark 375, tam + sayfalı güncelleme 575 token. Fark %12,59 azalma, sayfalama %34,03 artış. Bu sonuç model faturası veya gerçek oturum maliyetini göstermez. %60 hedefi doğrulanmadı.
