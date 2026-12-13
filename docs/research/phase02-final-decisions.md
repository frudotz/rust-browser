# Faz 0.2 · Nihai Mimari Karar Matrisi (GO / CONDITIONAL GO / NO-GO)

13 Aralık 2026 · Tüm Faz 0, Faz 0.1 ve Faz 0.2 ölçümleri ile [Faz 0.2 Bağımsız Mühendislik İncelemesi (Codex)](phase02-independent-review.md) bulgularının uzlaştırılmış nihai karar belgesidir. Açık uçlu araştırma bu belgeyle kapatılmakta; yalnızca ölçülebilir mühendislik kapıları ve kullanıcı onayı bekleyen başlangıç kararları bırakılmaktadır.
Dayanak raporlar: [Bağımsız İnceleme (Codex)](phase02-independent-review.md) · [CEF & GPUI+CEF](phase02-cef-and-gpui-integration.md) · [Blitz & Adaptif Benchmarklar](phase02-adaptive-and-benchmarks.md) · [Blitz Kaynak İncelemesi (Codex)](phase02-doc-engine-audit.md) · [Debloat vs Rebuild](debloat-vs-rebuild.md) · [Modüler Çekirdek](phase01-modular-core.md).

---

## 1. Uzlaştırılmış GO / CONDITIONAL GO / NO-GO Karar Tablosu

|Bileşen / Mimari Aday|Nihai Karar|Kanıt Özeti (`MEASURED` / `VERIFIED`)|Zorunlu Koşullar, Açık BLOCKER'lar veya Ret Gerekçesi|
|---|---|---|---|
|**1. Faz 1 Çekirdek: Rust Agent Daemon + Resource Governor (`rb-core..rb-agent-daemon`)**|**GO *(Kapsamı Sınırlı — Çekirdek Geliştirme)***|[Modüler Rust mimarisi](phase01-modular-core.md) hazır; [Python MCP PoC](../../poc/api/README.md) araç keşfini doğruladı; Chrome Governor `K1a/K1b` ile `48,3–58,3%` (Sınıf K) ve DNR ile `8,0%` (K-Filter) gösterdi.|**B1 açık:** Rust CLI/MCP/SDK sözleşmesi henüz tasarımdır. Üretim öncesi yetkili IPC, profil ayrımı, ayrıştırıcı sandbox'ı, yönlendirme/alt kaynak denetimi ve tahliye anında form/medya/WebSocket/sabitli/bilinmeyen durum yeniden denetimi zorunludur.|
|**2. Hedef Ürün Mimarisi: Adaptif 3 Katmanlı Tarayıcı (Tier 0 Parser + Tier 1 Blitz + Tier 2 GPUI+CEF Hot-Pool)**|**CONDITIONAL GO *(PoC Doğrulandı; Hedef Mimari Adayı)***|Karma 20 sekmede `42,69%` (ortalama `42,74%`, %95 GA `[41,85%, 43,81%]`, `keep=3`), statik 20 belgede `87,05%` (işçi), tek host 1 sekmede `261,68 MiB` (`−7,3%`).|**M1 & M6 açık:** Günlük ağırlıklı izde %50 RAM kabul koşulu (`GA alt sınırı ≥ %50`, sıfır kritik kayıp) henüz kanıtlanmadı; Tier 0 yönlendirme, GPUI piksel atlası ve dinamik sekme durum denetimi eksik.|
|**3. Tier 1 Hafif Doküman Motoru: Blitz `=0.3.0-beta.7` + `anyrender_vello_cpu`**|**CONDITIONAL GO *(Yalnız Güvenilir Yerel Belgeler — PoC)***|20 zengin HTML/CSS/tablo/SVG/PNG belgede `103,73 MiB` (`−87,05%` işçi vs Chrome 20), `4,42 MiB/belge`, kaydırma p95 `0,52 ms` (p50 `0,42 ms`), `20,72 MiB` ikili.|**B4 & M7 açık (İnternet içeriği için BLOCKER):** PoC'de `system-fonts` açık ve tek unsandboxed süreç kullanıldı. Üretim için belge başına OS sandbox, paketli font, SVGZ/DTD reddi, sert kotalar, GPUI IPC + erişilebilirlik ve Stylo `MPL-2.0` uyumu şarttır. **Tam web/JS için NO-GO.**|
|**4. Tier 2 Masaüstü Kabuğu: Tek-Host GPUI `0.3.0` + Çok Süreçli Sandboxed CEF `158.0.7` Alloy**|**CONDITIONAL GO *(macOS PoC; Win BLOCKED)***|macOS arm64'te 1 sekme `261,68 MiB` (`−7,3%`), 5 sekme `443,91 MiB` (`gpu −24,7%`), 10→1 `282,46 MiB` (`−50,9%`, Sınıf K), `747/747` `--seatbelt-client`, Seatbelt negatif (`41,16 KiB`) + TLS `-202`.|**Windows x64 BLOCKED** (ortam yok). **M3–M5 açık:** İmzalı macOS pakette `--use-mock-keychain` kaldırılmalı, rol bazlı sandbox + pozitif/SAN TLS + tek süreçte tekrarlı döngü + 8 saatlik sızıntı testi tamamlanmalıdır.|
|**5. E3 (`--process-per-site`) Aynı-Site Süreç Paylaşımı**|**HOLD / VARSAYILAN DIŞI DENEY *(Üretim NO-GO — B3)***|5 site / 20 sekmede `34,60%` (ortalama `34,50%`, %95 GA `[34,29%, 34,70%]`); S2 (`n=1`) çapraz-site `iframe`/`t4` PID ayrımını gösterdi (`t1` birlikte çöktü).|**B3 açık:** `*.localhost` ile OAC/COOP ayrıştırılamaz, `iframe` sağkalımı ölçülmedi ve ortak çökme nedeniyle tam Sınıf E değildir. Aynı-site çoklu köken + OAC/COOP açık/kapalı + gerçek `opener` deneyi olmadan opt-in olarak dahi açılmaz.|
|**6. K2 Anlık Görüntü Protokolü**|**NO-GO *(Üretim) / KESİNLİKLE KAPALI — B2***|S1 PoC'sinde 9 sır düz metne düşmedi ancak test mimarisinde kritik boşluklar bulundu.|**B2 açık:** CDP izin öncesi veri çekti, `setAAD` uygulanmadı, sayfa özniteliği kullanıcı onayı değildir, belge sürümü şifre çözümü sonrası doğrulanmadı ve TTL arka plan sıfırlaması yapılmadı. K2 üretimden tamamen dışlanır.|
|**7. MV3 DNR Native Reklam/İzleyici Engelleme (`U2`)**|**GO *(Mekanizma)* / CONDITIONAL *(Varsayılan Açık)***|10 haber sekmesinde `8,00%` RAM (ortalama `7,82%`, %95 GA `[7,49%, 8,11%]`), `%100` (`250→0`) istek ve `%83,07` ağ gövde baytı tasarrufu.|**M9 açık:** 7 kural `*.localhost` içindir ve `10/10` yalnızca 40 paragraf sayısını kontrol etmiştir. Varsayılan etkinleştirme öncesi gerçek internet sitelerinde uyumluluk ve başlık/işlev testi gerekir.|
|**8. Odaklı Sekme Geri Yükleme (`U1` — Discard / Hot-Pool)**|**CONDITIONAL GO *(PoC Geçti)***|`local_fast` p95 `32,9 ms`, `http_cached` p95 `42,3 ms`, `wan_80ms_rtt` p95 `195,1 ms` (`n=15`/rejim).|**M8 açık:** Zorunlu `reload` → `complete` ölçüldü (`n=15` p95=maks); canlı kontrole göre tıklamadan etkileşime gecikme, önbellek isabet doğrulaması ve CEF geri yükleme ölçümü eklenmelidir.|
|**9. Servo `v0.9.0` / Verso / Çift Tam Web Motoru (`Servo + Chrome`)**|**NO-GO**|Servo `-M -S` macOS arm64'te çalışma zamanı paniği (sandbox engeli) ve Chrome ile eşzamanlı çalıştırıldığında `+74,03 MiB` (`+%8,56`, `939,23` vs `865,20 MiB`, `1+8` vs `20` yük) net bellek cezası ([Faz 0.1](phase01-engines-and-gpui-cef.md)).|Yatırım durduruldu (Verso aktarımı `INFERRED`). Hafif statik içerik için Blitz Tier 1 çok daha düşük bellek ve risk sunar.|
|**10. Chromium Fork'u / Kendi Web Motoru / Ungoogled & Helium**|**NO-GO *(Fork/Motor)* / ELENDİ *(Ungoogled & Helium)***|Chromium güvenlik yama maliyeti tek/küçük ekip için sürdürülemez ([debloat-vs-rebuild.md](debloat-vs-rebuild.md)). Ungoogled ve Helium `NOT RUN` (ölçülmedi).|Fork ve sıfırdan motor bakım maliyetiyle elendi. Ungoogled/Helium RAM ölçümü yapılmadığı için performans hükmü verilmez; upstream güncelleme gecikmesi ve AI-native kontrol eksikliği nedeniyle elendi.|

---

## 2. Faz 0.2 Çıkış Kapıları Durumu (Bağımsız İnceleme Sonrası)

|Kapı|Durum|Gerekçe ve Kanıt|
|---|---|---|
|**Kapı 1 — Üretim Güvenliği (K2, E3, Daemon İzolasyonu, Blitz Sandbox)**|**AÇIK (Yeniden Açıldı — B1..B4)**|CEF Seatbelt negatif (`41,16 KiB`) + TLS `-202` PoC düzeyinde doğrulandı; ancak B1 (daemon izolasyonu), B2 (K2), B3 (E3) ve B4 (Blitz sandbox) üretim öncesi açık BLOCKER'lardır ([phase02-independent-review.md](phase02-independent-review.md)).|
|**Kapı 2 — CEF Yaşam Döngüsü, GPU Optimizasyonu & Tek-Host GPUI+CEF**|**PoC KAPANDI (macOS)**|macOS PoC çalıştı ve 3 döngüde bellek iadesi doğrulandı ([cef_opt_results.json](../../benchmarks/phase02/cef_opt_results.json), [gpui_cef_integrated_results.json](../../benchmarks/phase02/gpui_cef_integrated_results.json)); imzalı paket, rol bazlı sandbox ve 8 saatlik soak Faz 2 kapısında.|
|**Kapı 3 — Hafif Doküman Motoru (Blitz) & Adaptif 3 Katmanlı PoC**|**PoC KAPANDI (Yerel)**|Gerçek Blitz `0.3.0-beta.7` + eşzamanlı karma 20 sekme ölçüldü ([blitz_doc_engine_results.json](../../benchmarks/phase02/blitz_doc_engine_results.json), [adaptive_and_ci_results.json](../../benchmarks/phase02/adaptive_and_ci_results.json)); belge başına sandbox ve GPUI piksel köprüsü Faz 2 kapısında.|
|**Kapı 4 — UX Geri Yükleme (`U1`), Reklam Engelleme (`U2`) & Bootstrap %95 GA**|**PoC KAPANDI (Günlük %50 Açık)**|8 sınıfın ortalama %95 GA'sı doğrulandı; ancak şartnamedeki ağırlıklı günlük izde `GA alt sınırı ≥ %50` (sıfır kritik kayıp) hedefi Faz 1/2 birleşik ölçümüne bırakıldı.|
|**Kapı 5 — Windows x64 CEF Sandbox, Job Objects & Çok Platform Doğrulaması**|**BLOCKED (Ortam Yok)**|Makine yalnızca macOS arm64; macOS sonuçları Windows'a taşınamaz. Windows doğrulama ortamı sağlanana kadar Windows GA onayı verilemez.|

---

## 3. Aşamalı Uygulama Yol Haritası ve Kullanıcı Onayı Gerektiren Kararlar

Üretim geliştirme başlatılmamıştır. Bağımsız incelemeyle uyumlu, en düşük riskli ilerleme sırası:

1. **Faz 1 (Önerilen Başlangıç — Sınırlı GO):** Ortak Rust çalışma alanı (`rb-core`, `rb-governor`, `rb-parser-worker`, `rb-mcp-server`, `rb-cli`, `rb-agent-daemon`) + Chrome/Chromium üzerinde harici Resource Governor (DNR mekanizması + durum-denetimli korumalı tahliye; K2 kesinlikle kapalı, E3 varsayılan dışı). **Faz 1 çıkış şartı:** B1 (yetkili IPC, profil ayrımı, ayrıştırıcı sandbox'ı, tahliye anı durum denetimi) ve gerçek web üzerinde birleşik ağırlıklı günlük RAM/gecikme ölçümü.
2. **Faz 2 (macOS Alpha — CONDITIONAL GO):** Tek-host `GPUI 0.3 + Sandboxed CEF 158 Alloy` (imzalı/noter onaylı paket, `--use-mock-keychain` yok, 8 saatlik sızıntı testi) + belge başına OS-sandbox'lı **Tier 1 Blitz (`vello_cpu`)** okuyucu işçisi (B4 koşullarının tamamı kapatılarak).
3. **Faz 3 (Çapraz Platform & GA — BLOCKED Kapı Sonrası):** Windows x64 CEF sandbox / Job Objects doğrulaması, WPT/enerji ölçümleri ve Stylo `MPL-2.0` + Chromium/CEF dağıtım lisansı denetimi.

### Kullanıcı Onayı Bekleyen Kritik Kararlar
1. **Faz 1 çekirdek geliştirmeye geçiş:** Kapsamı sınırlı **GO** doğrultusunda Rust çalışma alanı (`rb-core..rb-agent-daemon` + Chrome Governor) ve B1 güvenlik test paketinin kodlanmasına başlama onayı.
2. **Hedef mimari yönü:** Adaptif 3 Katmanlı mimarinin (Tier 0 Parser + Tier 1 Blitz Okuyucu + Tier 2 GPUI+CEF Hot-Pool) Faz 2 hedefi olarak korunması; K2'nin kapalı, E3'ün varsayılan dışı ve Servo/Chromium fork'unun **NO-GO** olarak kapatılması.
3. **Lisans tercihi:** Çekirdek proje lisansı (`Apache-2.0` / `MIT`) ile Stylo `MPL-2.0` (dosya düzeyinde copyleft) ve CEF/Chromium üçüncü taraf dağıtım yükümlülüklerinin kabulü.
4. **Windows x64 doğrulama kaynağı:** Windows x64 CEF sandbox ve Job Objects testi için yerel Windows makine mi yoksa GitHub Actions `windows-latest` runner'ı mı kullanılacağı.
