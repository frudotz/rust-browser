# Faz 0.2 · Hafif Doküman Motoru (Blitz), Adaptif 3 Katmanlı Mimari, Güvenlik ve UX Benchmarkları

13 Aralık 2026 · **Apple M6, macOS 27.2.1 (`26B131`), arm64, 32 GiB RAM**.
Ham veriler: [blitz_doc_engine_results.json](../../benchmarks/phase02/blitz_doc_engine_results.json) · [security_gates_results.json](../../benchmarks/phase02/security_gates_results.json) · [restore_adblock_results.json](../../benchmarks/phase02/restore_adblock_results.json) · [adaptive_and_ci_results.json](../../benchmarks/phase02/adaptive_and_ci_results.json).
Denetim ve protokol: [Faz 0.2 Bağımsız İnceleme (Codex)](phase02-independent-review.md) · [Blitz Kaynak İncelemesi (Codex)](phase02-doc-engine-audit.md) · [CEF ve GPUI+CEF](phase02-cef-and-gpui-integration.md) · [Phase 0.2 README](../../benchmarks/phase02/README.md).

---

## 1. Gerçek Blitz `0.3.0-beta.7` Hafif Doküman Motoru Benchmarkı (`MEASURED`)

[Blitz kaynak denetiminin](phase02-doc-engine-audit.md) önerisiyle `blitz-dom`, `blitz-html`, `blitz-paint` ve `blitz-traits` `=0.3.0-beta.7` sürümünde sabitlendi ([Cargo.toml](../../poc/phase02/blitz_doc_engine/Cargo.toml), [main.rs](../../poc/phase02/blitz_doc_engine/src/main.rs), [bench_blitz_vs_chrome.py](../../benchmarks/phase02/bench_blitz_vs_chrome.py)).

- **Korpus ve kapsam:** Belge başına ortalama **`268,5 KiB`** zengin HTML/CSS (CSS Grid/Flexbox, `colspan`/`rowspan` içeren 18 HTML tablosu, satır içi `<svg>` (`usvg`), gömülü PNG raster çözümleme, bağlantılar, kod blokları ve Türkçe UTF-8 metin). `DummyNetProvider` ile çalıştırıldı; release ikili boyutu **`20,72 MiB`**.
- **Piksel ve PoC sınırları ([Faz 0.2 İnceleme B4 & M7](phase02-independent-review.md)):**
  - `1280×800` tuvalde ilk belgede `289.517` (`tiny-skia`) / `289.475` (`vello_cpu`) beyaz dışı piksel ve 30 kaydırma ofsetinde `15.938` / `9.932` piksel farkı doğrulandı; ancak yalnızca ilk belge çizilmiş, çizici ve tampon bellek örneklenmeden bırakılmıştır. Piksel farkı görsel tablo/SVG/PNG doğruluğunu veya etkileşimi tek başına kanıtlamaz.
  - PoC manifestinde `system-fonts` açıktır, işçi dosyaları doğrudan diskten okuyup tüm belgeleri tek süreçte tutmaktadır ve `DummyNetProvider` bir OS sandbox kısıtı değildir. Bu sonuçlar yalnızca **güvenilir yerel belgeler için Sınıf K-Reader PoC** kanıtıdır; tam web/JS uyumluluğuna eşdeğer **değildir**. Güvenilmez web içeriği için belge başına OS sandbox, paketli fontlar, SVGZ/DTD reddi, sert kaynak kotaları, GPUI IPC köprüsü ve erişilebilirlik testleri zorunlu **BLOCKER** kapılarıdır.

### 1, 12 ve 20 Zengin Belge Karşılaştırması (`n=3` blok koşu, medyanlar)

|Belge sayısı|Headed Chrome 158 (ağaç)|Blitz `tiny-skia` (işçi)|Blitz `vello_cpu` (işçi)|`vello_cpu` ilk çizim|`vello_cpu` kaydırma p50 / p95|`tiny-skia` kaydırma p50 / p95|Tasarruf (`vello_cpu` işçi vs Chrome)|
|---:|---:|---:|---:|---:|---:|---:|---:|
|**1 belge**|`274,73 MiB`|`20,34 MiB`|`19,72 MiB`|`2,86 ms`|`0,49 / 0,71 ms`|`0,24 / 2,16 ms`|`−92,8%` (işçi-yalnız)|
|**12 belge**|`584,06 MiB`|`69,36 MiB`|`68,22 MiB`|`1,97 ms`|`0,42 / 0,52 ms`|`0,21 / 1,68 ms`|`−88,3%` (işçi-yalnız)|
|**20 belge**|`801,84 MiB`|`104,58 MiB`|`103,73 MiB`|`1,96 ms`|`0,42 / 0,52 ms`|`0,20 / 1,67 ms`|`−87,1%` (işçi-yalnız)|

- **Marjinal belge maliyeti (`1 → 20`):** Blitz `vello_cpu` işçisi **`4,42 MiB/belge`**, Headed Chrome 158 **`27,74 MiB/sekme`** (**6,3× daha düşük**; işçi vs tam tarayıcı ağacı kıyaslaması). Ayrı GPUI kabuğu (`+30,9 MiB`, `MODELED`) eklendiğinde dahi 20 belgede `~134,6 MiB` (`−83,2%`) düzeyindedir, ancak GPUI `paint_image` piksel atlası ve belge başına sandbox ek yükü henüz ölçülmemiştir.
- **Çizici ödünleşimi:** `anyrender_vello_cpu` (`0.20.0`), 20 belgede kaydırma **p95**'te `tiny-skia`'dan **`3,21×`** (`0,52` vs `1,67 ms`) ve ilk çizimde `~2×` hızlıyken, **p50**'de `tiny-skia` daha hızlıdır (`0,20` vs `0,42 ms`). Her iki CPU çizicisi ek `wgpu` aygıtı gerektirmez (VRAM doğrudan ölçülmedi). İlk yerleşim (`first_resolve_ms`) medyanı `39–52 ms`'dir.

---

## 2. Adaptif 3 Katmanlı Mimari: Eşzamanlı Karma 20 Sekme PoC'si (`MEASURED`)

[adaptive_and_ci.py](../../benchmarks/phase02/adaptive_and_ci.py) ve [adaptive_and_ci_results.json](../../benchmarks/phase02/adaptive_and_ci_results.json):

### A. Tier 2 Soğuk Başlatma Gecikmesi (`n=5`)
İzole `GpuiCefHost.app` süreç başlangıcından ilk SPA `GPUI_CEF_LOADED` olayına geçen süre:
- **p50:** **`492,2 ms`** · **p95:** **`590,7 ms`** · Örnekler: `[476,8, 477,8, 492,2, 576,6, 590,7] ms`.
- **Sınır notu ([Faz 0.2 İnceleme M6](phase02-independent-review.md)):** Bu ölçüm [cef_bridge.mm](../../poc/phase02/gpui_cef_host/cef_bridge.mm) içindeki sabit `300 ms` bekleme gecikmesini de içerir ve gerçek bir Tier 1 belgeden kullanıcı tıklamasıyla yükseltme akışını değil, ham Tier 2 süreç başlangıcını ölçer.

### B. Eşzamanlı Karma 20 Sekme (12 Zengin Belge + 8 Dinamik SPA/Editör/Canvas, `n=5`, `3 AB / 2 BA`)

|Yapılandırma (`n=5` çiftli, `3 AB / 2 BA`)|Ayrı medyan (MiB)|Bileşen kırılımı|Tasarruf medyanı|Ortalama ve Bootstrap %95 GA|İşlev sınıfı|
|---|---:|---|---:|---|---|
|**Tek Motor: Headed Chrome 158** (20 sekme)|`840,48 MiB`|Tek Chromium ağaç|`0,00%`|—|Referans (tümü canlı)|
|**Adaptif Tepe:** Blitz (12) + GPUI+CEF (8 canlı)|`755,35 MiB`|`67,8M` Blitz + `687,4M` GPUI+CEF|`10,13%`|`10,67% [9,22%, 12,22%]`|Sınıf K-Adaptive (PoC)|
|**Adaptif Hot-Pool (`keep=3`):** Blitz (12) + GPUI+CEF|`483,19 MiB`|`67,8M` Blitz + `415,4M` GPUI+CEF|**`42,69%`**|`42,74% [41,85%, 43,81%]`|Sınıf K-Adaptive (PoC)|

- **PoC sınırları ([Faz 0.2 İnceleme M6](phase02-independent-review.md)):** Chrome yerel HTTP üzerinden ilk belgeyi gösterirken Blitz 12 belgeyi diskten okuyup beklemekte, GPUI+CEF ise ilk SPA'yı göstermektedir. Tier 0, otomatik yönlendirme, GPUI piksel aktarımı ve atlas belleği (`~4–19,8 MiB`/görünür tampon) henüz bağlı değildir; Hot-Pool en düşük 3 tarayıcı kimliğini tutarken kalan 5 dinamik sekmeyi düzenleme durumu denetlemeden kapatmaktadır. Buna karşın sonuç, **Servo+Chrome çift tam motor cezasının (`+74,03 MiB / +8,56%`, [Faz 0.1](phase01-engines-and-gpui-cef.md)) aksine**, Blitz + GPUI+CEF ikilisinin karma iş yükünde net bellek düşüşü potansiyelini doğrulayan **PoC kanıtıdır**.

---

## 3. Güvenlik Kapıları: S1 (K2) ve S2 (E3) — Bağımsız İnceleme Sonrası Dürüst Durum (`VERIFIED`)

[security_gates.mjs](../../benchmarks/phase02/security_gates.mjs), [security_gates_results.json](../../benchmarks/phase02/security_gates_results.json) ve [Faz 0.2 Bağımsız İnceleme (B2, B3)](phase02-independent-review.md):

### Gate S1 — K2 Anlık Görüntü Protokolü (`ÜRETİM İÇİN AÇIK / BLOCKER — B2`)
- **Ölçülenler:** `9` düşmanca sır öğesi içeren Chrome 158 test sayfasında `HardenedK2Store` PoC'si varsayılan kapalı (`default_off_blocked = true`), izinli taslak dışında sıfır kayıt (`secrets_leaked = 0`, `250 B` şifreli yük) ve bağlam/TTL reddi üretti.
- **Bağımsız inceleme sonucu (BLOCKER — K2 KAPALI KALMALI):**
  1. Test betiği izin kontrolünden önce URL'yi ve tüm alan değerlerini CDP üzerinden Node'a çekmiştir; yalnızca tek taslak izinli olduğundan hassas alan kara listeleri bağımsız sınanmamıştır.
  2. Sayfanın koyduğu `data-rb-allow-snapshot` özniteliği kullanıcı onayı değildir; izinli taslağa yazılan sır, yol/günlük/önizleme sızıntısı test edilmemiştir.
  3. AES-256-GCM şifrelemesinde **`setAAD` bağlaması yapılmamış**, sürüm özeti yalnızca etiket/kimliklerden üretilip dış üstveriden denetlenmiş, TTL ise yalnızca okuma sırasında tamponu silmiştir (zamanlayıcıyla arka plan sıfırlama ve gerçek yönlendirme/DOM geri yazımı eksiktir).
  - **Sonuç:** S1 kapısı **kapanmamıştır**; K2 kesinlikle **varsayılan KAPALI / üretim NO-GO** kalacaktır.

### Gate S2 — E3 (`--process-per-site`) İzolasyon ve Çökme Etki Alanı (`ÜRETİM İÇİN AÇIK / BLOCKER — B3`)
Tek tekrarlı (`n=1`/kol) Chrome 158 deneyinde `t0` (`sitea.localhost`, içinde `127.0.0.1` `<iframe>`), `t1` (`sitea.localhost`), `t2_oac` (`siteb.localhost`, `OAC: ?1`), `t3_coop` (`sitec.localhost`, `COOP: same-origin`) ve `t4_xsite` (`127.0.0.1`) OS PID'leri ve `Page.crash(t0)` sonrası sağkalım:

|Koşul|`t0` PID|`t1` PID|`t0_xiframe` (`127.0.0.1`) PID|`t2_oac` PID|`t3_coop` PID|`t4_xsite` (`127.0.0.1`) PID|`t0` çökünce sağkalım (`t1 / t2 / t3 / t4`)|
|---|---:|---:|---:|---:|---:|---:|---|
|Varsayılan Chrome 158|`1066`|`1069`|`1068`|`1071`|`1075`|`1076`|`✓ / ✓ / ✓ / ✓`|
|**E3 `--process-per-site`**|`1230`|`1230` (paylaşımlı)|`1232` (ayrı)|`1235` (ayrı)|`1239` (ayrı)|`1232` (ayrı)|**`✗ / ✓ / ✓ / ✓`**|

- **Bağımsız inceleme sonucu (BLOCKER — E3 VARSAYILAN DIŞI DENEY):** Çapraz-site `iframe` ve `t4` `t0`'dan ayrı PID'de (`1232`) kaldı, `t2/t3/t4` sağ çıktı ve `t1` ortak PID nedeniyle çöktü. Ancak `iframe` sağkalımı ölçülmedi, `Page.crash` hataları yakalanmadı, farklı `*.localhost` alt alanları tek başına OAC/COOP etkisini ayrıştırmaya yetmez (aynı site farklı kökenler başlık açık/kapalı + gerçek `window.open` ilişkisiyle sınanmalıdır) ve ortak çökme nedeniyle **E3 tam Sınıf E eşdeğerliği alamaz**.

---

## 4. UX Geri Yükleme Gecikmesi (U1) ve Reklam Engelleme A/B (U2) (`MEASURED`)

[restore_and_adblock.mjs](../../benchmarks/phase02/restore_and_adblock.mjs) ve [restore_adblock_results.json](../../benchmarks/phase02/restore_adblock_results.json):

### Gate U1 — Sekme Yeniden Yükleme Gecikmesi (`n=15` = `3×5` / rejim, `CONDITIONAL GO`)

|Ağ rejimi (`n=15`)|p50 (ms)|p95 / Maks (ms)|Min (ms)|`≤ 500 ms` PoC ölçümü|
|---|---:|---:|---:|---|
|`local_fast` (`0 ms`, `no-store`)|`20,9 ms`|`32,9 ms`|`12,7 ms`|Geçti (PoC)|
|`http_cached` (`max-age=3600`)|`18,6 ms`|`42,3 ms`|`8,4 ms`|Geçti (PoC)|
|`wan_80ms_rtt` (HTML + JS ayrı `+80 ms`)|`187,5 ms`|`195,1 ms`|`181,2 ms`|Geçti (PoC)|

- **Sınır notu ([Faz 0.2 İnceleme M8](phase02-independent-review.md)):** Sayaç odaklanma/etkinleştirme sonrasında başlayıp zorunlu `chrome.tabs.reload` → `complete` olayında durmuştur; discard dönüş değeri doğrulanmamış, zaman aşımları dışlanmış, `n=15` nedeniyle p95 maksimuma eşit çıkmış, HTTP önbellek isabeti doğrudan doğrulanmamış ve canlı kontrole göre tıklamadan etkileşime ek gecikme ile CEF geri yükleme süresi ölçülmemiştir.

### Gate U2 — MV3 DNR Reklam/İzleyici Engelleme A/B (`n=5`, `3 AB / 2 BA`, Mekanizma `GO`)
10 haber sekmesi (`40` paragraf + `12` reklam betiği + `4` reklam `<iframe>` + `9` izleyici piksel = `250` istek) üzerinde Standart Chrome 158 vs MV3 `declarativeNetRequest` statik kural seti (`SHA256 63e83d4ece57b22d209ca11f5f21d9aa4c1a27a985cfdb5f045cf3911cff5ac2`):
- **RAM tasarrufu (Sınıf K-Filter):** Medyan **`8,00%`** (`584,67 → 539,09 MiB`), ortalama `7,82%` (%95 GA `[7,49%, 8,11%]`).
- **Engellenen istekler ve ağ gövdesi:** **`250 → 0`** (`%100`), gövde baytı `376.530 → 63.730 B` (**`%83,07`** azalma).
- **Sınır notu ([Faz 0.2 İnceleme M9](phase02-independent-review.md)):** `10/10` kontrolü yalnızca `40` paragraf sayısını doğrulamıştır (başlık, metin ve işlev sınanmamış); 7 kural yalnızca `*.localhost` için yazılmış, uzantı hata ayıklaması yalnızca DNR kolunda açık kalmış ve iframe PID'leri ölçülmemiştir. Bu nedenle `%8` gerçek internet için alt sınır sayılamaz; varsayılan etkinleştirme öncesi gerçek web uyumluluk testi gerekir.

---

## 5. İşlev Sınıfına Göre Birleşik Bootstrap %95 Güven Aralıkları (`10.000` Örnekleme)

[adaptive_and_ci_results.json](../../benchmarks/phase02/adaptive_and_ci_results.json) çıktısı (tohum `2026`, `n_boot = 10.000`). **İstatistik notu ([Faz 0.2 İnceleme M2](phase02-independent-review.md)):** Betik, iki ondalığa yuvarlanmış `100 × (1 − aday/taban)` oranlarını yeniden örnekleyerek **ortalama** için %95 güven aralığı (`GA`) hesaplar (medyanın GA'sı değildir; erken yuvarlama olmadan E2 ve U2 alt uçları `5,39%` ve `7,48%` olur).

|İşlev sınıfı|Optimizasyon ve senaryo|`n`|Tasarruf medyanı|Ortalama ve %95 GA (`n_boot=10.000`)|Min – Maks|
|---|---|---:|---:|---|---|
|**Sınıf E adayı**|`E2` Freeze + Bellek temizliği (20 sekme, Faz 0.1)|`5`|`5,62%`|`5,57% [5,40%, 5,74%]`|`5,31 – 5,79%`|
|**Sınıf E adayı** *(tam E değil)*|`E3` `--process-per-site` (5 site / 20 sekme, Faz 0.1)|`5`|`34,60%`|`34,50% [34,29%, 34,70%]`|`34,16 – 34,76%`|
|**Sınıf K-Filter**|`U2` MV3 DNR statik kural seti (10 haber sekmesi, `3 AB/2 BA`)|`5`|`8,00%`|`7,82% [7,49%, 8,11%]`|`7,27 – 8,26%`|
|**Sınıf K** (Durum kayıplı)|`K1a` Korumalı discard (20 sekme, 4 editör korunan, Faz 0.1)|`5`|`48,32%`|`48,46% [48,23%, 48,76%]`|`48,13 – 49,06%`|
|**Sınıf K** (Durum kayıplı)|`K1b` Tüm arka plan discard (20 sekme, Faz 0.1)|`5`|`58,26%`|`58,32% [58,02%, 58,73%]`|`57,89 – 59,08%`|
|**Sınıf K-Adaptive** (PoC)|Blitz (12 belge) + GPUI+CEF (8 canlı dinamik, `3 AB/2 BA`)|`5`|`10,13%`|`10,67% [9,22%, 12,22%]`|`8,87 – 13,37%`|
|**Sınıf K-Adaptive** (PoC)|Blitz (12 belge) + GPUI+CEF Hot-Pool (`keep=3`, `3 AB/2 BA`)|`5`|`42,69%`|`42,74% [41,85%, 43,81%]`|`41,25 – 44,64%`|
|**Sınıf K-Reader** (PoC)|Blitz `vello_cpu` (20 belge, işçi) vs Chrome 20 (blok koşu)|`3`|`87,05%`|`86,96% [86,75%, 87,07%]`|`86,75 – 87,07%`|

### %50 ve %70 RAM Hedeflerine İlişkin Dürüst Durum (`Faz 0.2 İnceleme M1`)
- [Kaynak Verimliliği Şartnamesi](resource-efficiency.md) ağırlıklı günlük izde, tüm süreçlerin zamana göre ortalamasında, sıfır kritik durum kaybıyla **%95 GA alt sınırının ≥ %50** olmasını şart koşar.
- **Günlük %50 RAM hedefi bu şartnameye göre HENÜZ KANITLANMAMIŞTIR:**
  - `K1a` (`[48,23%, 48,76%]`) ve Adaptif `keep=3` (`[41,85%, 43,81%]`) `%50` alt sınırının altındadır.
  - `K1b` (`[58,02%, 58,73%]`) ve CEF `keep=1` (`−63,5%`) `%50`'yi aşar ancak 19 arka plan sekmesinin canlı durumunu kapatır (**Sınıf K**).
  - `K + K-Filter + K-Adaptive` birleşimi ile 50–100 sekmede `%70` hedefi henüz bir arada ve uzun günlük izde ölçülmemiştir.
- **Çıkarım:** `%50` ana hedef ve `%70` ileri araştırma hedefi **açık mühendislik hedefleri** olarak korunur; Faz 1/2'de ağırlıklı uzun iz üzerinde `DNR + korumalı tahliye + Tier 1 Blitz` birleşimi birlikte ölçülerek kesin kabul testi yapılacaktır.
