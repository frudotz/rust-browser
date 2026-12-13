# Faz 0.2 · CEF 158 Optimizasyonu, Güvenlik Doğrulaması ve Tek-Host GPUI+CEF Bütünleşmesi

13 Aralık 2026 · **Apple M6, macOS 27.2.1 (`26B131`), arm64, 32 GiB RAM** · Chromium/CEF `158.0.8127.108` (`158.0.7+g8900448`) · GPUI `0.3.0` · Rust `1.100.1`.
Ham veriler: [cef_opt_results.json](../../benchmarks/phase02/cef_opt_results.json) · [cef_seatbelt_negative.log](../../benchmarks/phase02/cef_seatbelt_negative.log) · [gpui_cef_integrated_results.json](../../benchmarks/phase02/gpui_cef_integrated_results.json) · [Yeniden üretim protokolü](../../benchmarks/phase02/README.md).
Bağımsız inceleme ve önceki bulgular: [Faz 0.2 Bağımsız İnceleme (Codex)](phase02-independent-review.md) · [Faz 0.1 Motor ve GPUI+CEF](phase01-engines-and-gpui-cef.md) · [Faz 0.1 Bağımsız İnceleme](phase01-independent-review.md).

**Özet Karar:** macOS arm64 üzerinde **tek yerel host süreçli GPUI `0.3.0` + çok süreçli Seatbelt sandbox'lı CEF `158.0.7` Alloy** PoC mimarisi deneysel olarak çalıştırıldı (**CONDITIONAL GO — yalnızca macOS PoC**). Arka plan görünümlerini gizleme GPU belleğini −%51,5 düşürdü; `on_before_close` geri çağrılarıyla 3 döngüde bellek iadesi doğrulandı (D1→D3 artışı `+1,4` ile `+8,1 MiB`, uzun sızıntı testi açık). 1 canlı sekmede `261,68 MiB` (eşleştirilmiş Chrome `282,39 MiB`'den `−7,3%`), 5 canlı sekmede `443,91 MiB` (`+0,5%`, GPU `−24,7%`), 10→1 Sınıf K tahliyede Chrome 10 sekmeye göre `−50,9%` (`282,46` vs `575,31 MiB`) ölçüldü. **Windows x64 CEF sandbox / Job Objects kapısı donanım yokluğu nedeniyle BLOCKED durumdadır.**

---

## 1. Faz 0.1'deki CEF +%59,1 Fazla Bellek ve İade Sorununun Analizi (`MEASURED`)

Faz 0.1'de naif CEF Alloy PoC'si 20 sekmede `1.300,2 MiB` tüketmiş, 20→19 kapatma sonrası bellek iade etmemişti (`1.302,9 MiB`, `22 → 22` renderer). Faz 0.2'de eşleştirilmiş pencereli Chrome 158 (ekstra boş sekme olmadan) ve CEF yapılandırmaları `n=3` tekrarla profillendi ([bench_cef_opt.py](../../poc/phase02/cef_opt/bench_cef_opt.py), [main.mm](../../poc/phase02/cef_opt/main.mm)).

|Yapılandırma (20 sekme, eşleştirilmiş 5 arketip, `n=3`)|Toplam medyan (MiB)|GPU medyan (MiB)|Renderer medyan (MiB)|Süreç / Renderer|Öne çıkan GPU VM kategorileri (`footprint -j`)|
|---|---:|---:|---:|---:|---|
|**Headed Chrome 158** (eşleştirilmiş)|`808,48`|`110,22`|`566,72`|`30 / 26`|Chrome arka plan sekmelerini görünmeden rasterleştirmez|
|**CEF-Naive** (20 canlı `NSView`)|`1.286,38` (`+59,1%`)|`330,89`|`810,59`|`26 / 22`|`IOSurface 143,3M`, `Owned graphics 92,6M`, `IOAccelerator 32,1M`|
|**CEF-Hidden-Alive** (`[v setHidden:YES]` + `was_hidden(1)`)|`1.100,71` (`+36,1%`)|`160,41` (`-51,5%`)|`796,36`|`26 / 22`|`IOSurface 59,7M`, `Owned graphics 41,6M`, `IOAccelerator 5,8M`|
|**CEF-Detached** (`[v removeFromSuperview]` — *tahliye!*)|`287,43`|`60,91`|`97,93`|`7 / 3`|`IOSurface 5,1M` (**UYARI:** 3 renderer kaldı; 19 kapanış onayı kaydedilmedi)|

### Gözlenen Etkenler ve Metodoloji Sınırları (`VERIFIED / MEASURED`)
1. **Arka plan görünüm gizlemesi (`−170,5 MiB` GPU düşüşü):** `CEF-Hidden-Alive` kolunda `[view setHidden:YES]` ile `host->was_hidden(host, 1)` birlikte uygulanarak (tüm `22/22` renderer canlı kalırken) GPU belleği **−%51,5 (`330,89 → 160,41 MiB`)**, `IOSurface` `143,3 → 59,7 MiB` düştü.
   - **Kapsam notu ([Faz 0.2 İnceleme M4](phase02-independent-review.md)):** [main.mm](../../poc/phase02/cef_opt/main.mm) naif kolda da arka plan pencerelerini `hidden=1` ile başlatmaktadır ve CEF 158 başlıklarında `was_hidden` yalnızca penceresiz (OSR) çizim için tanımlıdır (PoC pencerelidir). Görünürlük, V8, raster ve nesne referans ömrünün tekil katkıları ayrı deneylerle izole edilmemiştir; `cef_hidden_alive_20` kolu ayrı bir koşu olarak JSON'a eklenmiştir ([README](../../benchmarks/phase02/README.md)).
2. **Arka plan sekme renderer farkı (`+229,6 MiB`):** Tüm `22` renderer canlı tutulduğunda CEF-Hidden-Alive renderer toplamı Chrome 20'den `229,6 MiB` (`796,36` vs `566,72 MiB`) yüksektir. Bu fark canlı sekmeleri koruyarak değil, aktif görünüm havuzu (**Hot-Pool**) ve uyutma/tahliye ile düşürülebilmektedir.
3. **Kapanış callback zinciri ve macOS `removeFromSuperview` davranışı:**
   - `cef_life_span_handler_t::do_close` ve `on_before_close` geri çağrılarının doğrulanmasıyla 20→tahliye sonrası renderer'ların gerçekten kapandığı kanıtlandı.
   - macOS CEF Alloy'da `[view removeFromSuperview]` çağırmak 19 arka plan tarayıcısını sonlandırmaktadır (`22 → 3` renderer; ancak bu kolda `on_before_close` sayacı ayrı kaydedilmemiştir). Canlı arka plan gizleme için `removeFromSuperview` kullanılmamalıdır.

---

## 2. Üç Döngülü Hot-Pool Bellek İadesi Stres Testi (`MEASURED`)

[main.mm](../../poc/phase02/cef_opt/main.mm) içinde `host->close_browser(host, 1)` + `do_close` + tüm `on_before_close` geri çağrılarının kesin beklenmesi (`CEF_EVICT_CONFIRMED`) uygulandı. Her sıcak havuz boyutu (`keep=1, 3, 5`) için tek CEF sürecinde arka arkaya **3 tam 20 sekme aç → tahliye et döngüsü** (`n=1 × 3 döngü`) koşuldu ([cef_opt_results.json](../../benchmarks/phase02/cef_opt_results.json)):

|Hot-Pool (`keep`)|En yüksek tepe (3 döngü)|Döngü 1 sonrası|Döngü 2 sonrası|Döngü 3 sonrası|Kalan süreç / renderer|D1→D3 artışı|Chrome 20 (`808,48M`) farkı (medyan / D3, Sınıf K)|
|---|---:|---:|---:|---:|---:|---:|---:|
|`keep=1` (`19` tahliye)|`1.297,13 MiB` (D0)|`293,82 MiB`|`295,01 MiB`|`297,90 MiB`|`7 / 3`|`+4,08 MiB` (`+1,4%`)|`−63,5%` / `−63,2%`|
|`keep=3` (`17` tahliye)|`1.295,72 MiB` (D0)|`430,54 MiB`|`420,59 MiB`|`431,96 MiB`|`9 / 5`|`+1,42 MiB` (`+0,3%`)|`−46,7%` / `−46,6%`|
|`keep=5` (`15` tahliye)|`1.292,49 MiB` (D2; D0 `1.284,22`)|`538,25 MiB`|`542,20 MiB`|`546,39 MiB`|`11 / 7`|`+8,14 MiB` (`+1,5%`)|`−32,9%` / `−32,4%`|

- **Doğrulanan kısım:** Üç döngünün tamamında `19/17/15` tarayıcı için `on_before_close` alındı, renderer sayısı `22 → 3 / 5 / 7` düzeyine indi ve GPU belleği geri verildi (`339,9 → 60,7–63,3 MiB`).
- **Açık sınırlamalar ([Faz 0.2 İnceleme M5](phase02-independent-review.md)):** D1→D3 arasında `+1,42` ile `+8,14 MiB` artış gözlendi; bunun tarayıcı önbellek ısınması mı yoksa küçük bir bellek sızıntısı mı olduğu 3 döngüyle kesinleştirilemez ve 8 saatlik uzun sızıntı testi gerekir. `keep=3` ilk dalgasında 9 geçici `ERR_CONNECTION_RESET (-101)` yeniden denemesi oldu, döngü sonunda `20/20` eşsiz sekme doğrulandı. Hot-Pool tahliyesi arka plan sekmesinin canlı JS durumunu kapattığı için **Sınıf K** kategorisindedir.

---

## 3. CEF Güvenlik ve Sandbox Doğrulaması (`VERIFIED` — Sınırlı Kapsam)

Chromium'un çok süreçli mimarisi ve macOS Seatbelt sandbox'ı hiçbir deneyde kapatılmadı (`no_sandbox = 0`, `single_process = 0`).

|Güvenlik denetimi|Yöntem ve ham kanıt|Sonuç ve kalan kapsam|
|---|---|---|
|**Çekirdek sandbox varlığı (`--seatbelt-client`)**|CEF ve GPUI+CEF toplam 60 anlık ölçümde 747 yardımcı süreç gözlemi ([cef_opt_results.json](../../benchmarks/phase02/cef_opt_results.json), [gpui_cef_integrated_results.json](../../benchmarks/phase02/gpui_cef_integrated_results.json))|**PASS (Varlık)** — `747/747` GPU/Renderer/Utility gözleminde `--seatbelt-client=`, sıfır `--no-sandbox`. Her rolün etkin politika matrisini tek başına sınamaz.|
|**Seatbelt negatif kanıtı**|[helper.mm](../../poc/phase02/cef_opt/helper.mm) sandbox başlatıldıktan sonra paket dışı framework yüklemeyi dener ([cef_seatbelt_negative.log](../../benchmarks/phase02/cef_seatbelt_negative.log), `42.146 B` / `41,16 KiB`)|**PASS (Sınırlı)** — 32 satır açık `file system sandbox blocked open()`, 32 yükleme hatası ve exit `102` doğrulandı. Rol bazlı (GPU/Renderer/Utility) ayrı ret matrisi üretim öncesi açıktır.|
|**TLS fail-closed doğrulaması**|Kendinden imzalı HTTPS sunucuya `CefOpt.app` ile istek ([bench_cef_opt.py](../../poc/phase02/cef_opt/bench_cef_opt.py))|**PASS (Negatif)** — `CEF_LOAD_ERROR code=-202`, `page_loaded=false`, `server_http_hits=0`. Ancak betik genel `CEF_LOAD_ERROR` kontrolü yapar ve sertifika CN/SAN IP ile eşleşmez; üretim öncesi geçerli-sertifika pozitif kontrolü + eşleşen SAN + kesin `-202` koşulu eklenmelidir.|
|**İmzasız paket Keychain notu**|macOS `OSCrypt` Safe Storage nedeniyle testlerde `--use-mock-keychain` geçildi|**AÇIK ÜRETİM KAPISI** — Developer ID imzalama + notarization sonrası `--use-mock-keychain` kaldırılıp gerçek Keychain ve Safe Browsing sınanmalıdır.|
|**Windows x64 CEF Sandbox / Job Objects**|Bu makine yalnızca macOS arm64 (Apple M6); Windows test ortamı yok|**BLOCKED** — Windows için hiçbir doğrulanmamış sonuç üretilmedi.|

---

## 4. Tek Yerel Host Süreçli GPUI `0.3.0` + Çok Süreçli CEF `158.0.7` Bütünleşmesi (`MEASURED`)

[poc/phase02/gpui_cef_host/](../../poc/phase02/gpui_cef_host/src/main.rs) ve [cef_bridge.mm](../../poc/phase02/gpui_cef_host/cef_bridge.mm) ile **GPUI veya CEF'i fork'lamadan** tek yerel macOS host süreci (`GpuiCefHost.app`) kuruldu:

- **Mimari çözüm:** GPUI önce kendi `GPUIApplication` örneğini başlatır; ardından [cef_bridge.mm](../../poc/phase02/gpui_cef_host/cef_bridge.mm) Objective-C çalışma zamanı üzerinden (`class_addProtocol`, `class_addMethod`, `method_setImplementation`) `CefAppProtocol` (`isHandlingSendEvent`, `setHandlingSendEvent:`, `sendEvent:`) uygulamasını GPUI'nin uygulama sınıfına ekler. CEF, `external_message_pump = 1` ile GPUI'nin ana `NSRunLoop` döngüsünde çalışırken tüm Chromium GPU, Renderer ve Utility yardımcıları ayrı Seatbelt sandbox'lı alt süreçler olarak kalır.
- **Ölçüm sonuçları (`n=3`, [gpui_cef_integrated_results.json](../../benchmarks/phase02/gpui_cef_integrated_results.json), [build_and_bench.py](../../poc/phase02/gpui_cef_host/build_and_bench.py)):**

|Senaryo (`n=3`)|GPUI+CEF Toplam medyan|Host (`GPUI+CEF`) medyan|GPU medyan|Renderer süreç / SB|Eşleştirilmiş Chrome 158|Fark (GPUI+CEF vs Chrome)|
|---|---:|---:|---:|---:|---:|---:|
|**1 canlı sekme**|`261,68 MiB`|`71,16 MiB`|`45,02 MiB`|`3 / 3` (`gpu 1, util 2`)|`282,39 MiB`|**`−7,3%`** (`−20,7 MiB`)|
|**3 canlı sekme**|`336,11 MiB`|`74,52 MiB`|`45,41 MiB`|`5 / 5`|Ölçülmedi|GPU 1→3 sekmede sabit (`+0,4 MiB`)|
|**5 canlı sekme**|`443,91 MiB`|`79,75 MiB`|`79,16 MiB`|`7 / 7`|`441,57 MiB` (`gpu 105,2M`)|**`+0,5%`** (GPU `−24,7%`)|
|**10 canlı sekme (tepe)**|`671,43 MiB`|`87,36 MiB`|`116,08 MiB`|`12 / 12`|`575,31 MiB`|`+16,7%`|
|**10 → 1 Hot-Pool tahliye**|`282,46 MiB`|`81,71 MiB`|`54,92 MiB`|`3 / 3` (`9` kapatıldı)|`575,31 MiB` (Chrome 10)|**`−50,9%`** (Sınıf K)|

### Mühendislik Değerlendirmesi ve Açık Kapılar
- Ayrı GPUI (`30,9 MiB`, Faz 0.1) + ayrı CEF (`247,46 MiB`, Faz 0.2) medyanlarının toplamına (`278,36 MiB`) kıyasla tek host `~16,7 MiB` daha düşüktür (`MODELED` — iki ayrı medyan toplamından türetilmiştir, doğrudan çiftli deney değildir).
- **Kapsam notu ([Faz 0.2 İnceleme M5](phase02-independent-review.md)):** Chrome kolu sıralı CDP ile, GPUI+CEF kolu toplu HTTP 200 olayıyla ölçülmüştür; görünüm boyutları ve hazır olma koşulları birebir eşlenmemiş, GPUI sekme/adres çubuğu statik bırakılmıştır. `10 → 1` kolu 3 ayrı süreç başlatımıdır; tek GPUI+CEF sürecinde tekrarlı aç/kapa, temiz kapanış, `resize`/klavye odak köprüsü, imzalı bundle Keychain testi, 8 saatlik sızıntı testi ve Windows x64 sandbox doğrulaması (`BLOCKED`) tamamlanmadan üretim onayı verilemez.
