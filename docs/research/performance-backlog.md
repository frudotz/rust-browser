# Performance Optimization Backlog
[Şartname](resource-efficiency.md) ortak kabul kapısıdır. Her satır bağımsız araştırma paketi. HYPOTHESIS · kazanç kaynağı teorik üst sınırdır, aynı baytlar tekrar toplanmaz. E eşdeğerlik aranır, K özellik veya durum kaybı ayrı sunulur. Saatler PoC, bakım tahmini her motor güncellemesinde D <4, O 4–16, Y >16 saat. Laboratuvar ölçümleri haricinde durum BACKLOG. Sağlayıcı Codex ve yerel test, sahibi performans rolü, güvenlik değişikliklerini ayrı reviewer kontrol eder. Girdi LAB, her satırın çıktısı eşlenmiş ham ölçüm ve geç / dur kararıdır. Kapsam dışı tümünde motor güvenlik ayarlarını gevşetmek.

|ID · sıra · sınıf|İş / bağımlılık|Potansiyel ve uygulanabilirlik|Saat / bakım|Güvenlik|UX riski|Kontrol ve kabul|
|---|---|---|---|---|---|---|
|R01 P1 E|Adaptif çok motor / P5|Statik işte açılmayan Chromium eksi ikinci runtime. Orta|60–120 Y|Çerez taşımama|Yanlış başarı, çift bekleme|SPA ve statik karışımında fallback dahil maliyet düşer, eksik başarı 0|
|R02 P1 K|Native salt metin okuyucu / P0|Görsel yüzey ve JS yükü kalkar. Yüksek|32–80 O|Aktif içerik yok, URL kontrolü|Form ve düzen yok|Tablo ve dipnot eşit, reader etiketi zorunlu|
|R03 P1 E|Tahminli yaşam döngüsü / R04|Gereksiz aktif süre. Orta|40–96 O|Skor cihazda|Yanlış dondurma|Kayıtlı sentetik dönüş izinde LRU'ya karşı daha az yanlış seçim|
|R04 P0 E|Belleğe göre kabul / P7|Paralel iş tepe yükü. Yüksek|24–48 D|Kira başına kota|Kuyruk gecikmesi|20 işte adalet, tavan ve iptal. Açlık yok|
|R05 P1 K|Uyutma ve geri açma / R03|Soğuk sekme özel belleği. Orta|64–140 Y|Sırlar kayda girmez|JS durumu kaybı|19 kapatma deneyi başlangıç. POST ve formlar korunur, restore p95 raporlanır|
|R06 P2 E|JS heap / P1|Tutulan nesne ve boş kapasite. Düşük|40–90 Y|V8 güvenlik ayarları sabit|GC takılması|Sızıntılı fixture retained heap azalır, frame p95 bozulmaz. Zorla GC yalnız teşhis|
|R07 P1 E|Timer ve worker / P1|Görünmeyen iş CPU zamanı. Orta|32–72 O|SW sınırları korunur|Bildirim ve ses gecikmesi|10 dk görünmez testte çağrı sürekliliği ve CPU farkı|
|R08 P1 E|GPU ve compositor / P2|Kopya yüzey ve thumbnail belleği. Orta|60–160 Y|Yüzeyler profil kapsamlı|Siyah kare, input gecikmesi|2x DPI video resize izinde kopya sayısı ve frame kaybı karşılaştır|
|R09 P1 E|Cache tekilleştirme ve sıkıştırma / P0|Tekrarlı çıktı eksi indeks. Yüksek|32–72 O|Partition, Vary, no-store, boyut limiti|Açma gecikmesi|Aynı partition'da hash eşit, siteler arası hit 0, CPU dahil net kazanç|
|R10 P0 E|İhtiyaçta hizmet başlatma / API|Boştaki motor ve daemon. Yüksek|16–40 D|Eski lease canlanmaz|Soğuk açılış|Statik 100 görevde Chromium spawn 0, cold p95|
|R11 P2 E|Güvenli süreç kullanımı / P1|Aynı güven alanı başlatma yükü. Düşük|48–120 Y|Yalnız upstream seçim, site isolation sabit|Çökme etki alanı|Profil değişiminde süreç paylaşımı 0, kanıt yoksa ret|
|R12 P0 E|Allocator profili / LAB|Fragmentasyon ve tutulan buffer. Yüksek|16–40 O|Heap dump paylaşılmaz|Profil yükü|100 yükle bırak döngüsünde canlı bayt ve footprint eğimi, profiler kapalı kontrol|
|R13 P2 K|Native reklam filtresi / lisans|Engellenen medya ve script eksi liste. Orta|40–100 Y|İmzalı liste, geri dönüş|Site kırılması|Opt-in ve site istisnası, false positive ve ağ baytı ayrı|
|R14 P2 K|Eklenti bütçesi / MV3|Boşta worker yükü. Düşük|80–180 Y|İzin ve profil ayrımı|Event kaçırma|İzinli event tekrarında kayıp varsa eşdeğer sınıfa girmez|
|R15 P1 K|Oyun ve düşük kaynak / R04|Ajan ve ön yükü erteleme. Yüksek|24–64 O|Koruma değişmez|Geç sonuç|Harici oyun frame p99, ajan bekleme ve aktif çağrı birlikte ölçülür|
|R16 P2 E|PGO, Thin/Fat LTO / CI|Rust shell kod boyutu, CPU. Orta|24–64 O|Aynı hardening ve imza|Derleme, açılış|arm64 ve x64 ayrı eğitim, ayrık doğrulama izinde binary ve p95, hazır CEF değişmez|
|R17 P0 E|OS basıncı / R04|Swap ve zorunlu kapanma. Yüksek|24–64 O|OS korumaları açık|Sık mod değişimi|Sentetik warning/critical/normal replay, 30 sn histerezis, korunan kayıp yok|
