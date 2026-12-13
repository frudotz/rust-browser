# Phase 0.1 — Chromium Renderer Bellek Profili, Uzun Süreli Memory Saver ve Yaşam Döngüsü Optimizasyonu

13 Aralık 2026 · Phase 0.1 (WP1–WP3) · **MEASURED / VERIFIED** (Codex bağımsız inceleme düzeltmeleri işlendi). Platform: Apple M6, macOS 27.2.1 (arm64, 32 GiB RAM, 12 CPU çekirdeği), Google Chrome `158.0.8127.108`. [Bağımsız inceleme](phase01-independent-review.md) · [Yeniden üretim protokolü](../../benchmarks/phase01/README.md) · [Önceki mimari itiraz](debloat-vs-rebuild.md) · [Kaynak verimliliği şartnamesi](resource-efficiency.md).

## 1. Yönetici Özeti ve Temel Bulgular

100 sekmeli Phase 0 ölçümünde arka plan renderer süreçlerinin toplam belleğin **%71,5'ini** oluşturması üzerine araştırma odağı arayüz kabuğundan doğrudan **Chromium renderer süreçlerinin iç anatomisine ve yaşam döngüsüne** kaydırıldı.

- **VERIFIED (Chromium 158 kaynak kodu):** Chrome'un en agresif **Memory Saver Maximum (`kAggressive`)** modu normal bellek baskısında proaktif tahliye için **2 saat** (`base::Hours(2)`) bekler (`kMedium`: 4 saat, `kConservative`: 6 saat). DevTools bağlı sekmeler (`kDevToolsOpen`), form/düzenleme görmüş sekmeler (`HadFormInteraction`, `HadUserEdits`), sesli, WebRTC, PDF ve sabitlenmiş sekmeler tahliyeden korunur. 32 GiB RAM'li masaüstünde `UrgentPageDiscardingPolicy` kritik bellek baskısına ulaşmadan devreye girmez.
- **MEASURED (Renderer iç profili):** `Origin-Agent-Cluster: ?1` ile 20 ayrı kökende açılan Chrome 158 sekmelerinde **20/20 ayrı üst-belge renderer PID'si** gözlendi. Yalnızca 271 baytlık en küçük belge (`minimal`, hazır işareti JS dahil) aktifte **16,66 MiB**, hiç etkinleştirilmemiş arka planda **22,56 MiB** (`22,62 MiB` aktif dahil 4 sekme ortalaması) fiziksel ayak izi tüketti.
- **MEASURED (Sınıf E — Sıfır Durum Kaybı Adayları):**
  - `E1` Yalnız dondurma (`Page.setWebLifecycleState('frozen')`): toplam **%0,93** / renderer **%0,08** tasarruf.
  - `E2` Dondurma + GC + Kritik Bellek Baskısı (E1 sonrasında sabit sırada): toplam **%5,62** / renderer **%6,66** tasarruf; E2 sonunda 19/19 JS işareti ve 4/4 `notes` alanı korundu.
  - `E2-X` (`Memory.forciblyPurgeJavaScriptMemory`): Chromium'da `OomIntervention` tetikleyerek varsayılan V8 yürütme bağlamını bozduğu gözlendi (`Cannot find default execution context`); **Class E için yasaklıdır**.
  - `E3` Aynı-Site Süreç Konsolidasyonu (`--process-per-site`, 5 kökende 20 sekme, OAC başlığı kapalı): toplam `813,73 → 533,94 MiB` (**%34,60 toplam**, **%46,76 renderer**, `27 → 12` renderer süreci). **Sınır:** Bu deneyde farklı-site iframe, COOP/OAC, durum korunumu ve ortak çökme etki alanı ayrıca doğrulanmadı (Phase 0.2 kapısı).
  - **Önemli Şerh:** `E2` ve `E3` bu düzenekte ölçülmüş nokta sonuçlarıdır; evrensel bir Class E üst sınırı ilan edilmez.
- **MEASURED (Sınıf K / K-Hibrit — Yeniden Yüklemeye Dayalı Tahliye):**
  - `K1a` Korumalı Native Discard (15/19 arka plan tahliye, 4 editör URL türüne göre atlandı): `817,45 → 423,08 MiB` (**%48,32 toplam**, **%56,20 renderer**); GPU medyanı **`111,27 → 49,75 MiB` (eşlenmiş −%55,29)**.
  - `K1b` Tüm Arka Plan Discard (19/19 tahliye): `817,45 → 341,58 MiB` (**%58,26 toplam**, **%69,67 renderer**); 9 renderer süreci (176,3 MiB) canlı kalmıştır (kalan 8 arka plan/yardımcı sürecin rol atfı bu deneyde ayrı eşlenmemiştir).
  - `K2` Snapshot + Discard + Restore PoC: 19 sekme için Node tarafında tutulan JSON snapshot **2.672 B**. Test edilen 5 sekmede JS işareti 0/25 ve yerel taslak 0/5 hayatta kalmış, enjeksiyon sonrası `notes` 5/5 geri yazılmıştır (`0,31–1,80 ms`). **BLOCKER Güvenlik Şerhi:** Mevcut PoC yalnızca `password` ve `hidden` türlerini dışlar; tam URL, başlık ve normal metin alanları OTP/belirteç içerebilir. Üretimde K2 **varsayılan kapalı** olmalı, oturum+sekme+köken+belge sürümüne bağlanmalı, şifrelenmeli ve sır-sızıntı negatif testlerinden geçmelidir.

---

## 2. Chromium 158 Memory Saver Kaynak Kodu ve Uzun Süreli Bekleme (WP1)

### 2.1 Birincil Kaynak Doğrulaması (`chromium/158.0.8127.108`)
- [`memory_saver_mode_policy.cc` L220–L243](https://github.com/chromium/chromium/blob/158.0.8127.108/chrome/browser/performance_manager/policies/memory_saver_mode_policy.cc#L220-L243): Proaktif tahliye bekleme süreleri sabittir: `kConservative` = **6 saat** (en çok 5 yeniden ziyaret), `kMedium` = **4 saat** (15 ziyaret), `kAggressive` (Maximum) = **2 saat** (15 ziyaret).
- [`discard_eligibility_policy.cc` L37, L277–L440](https://github.com/chromium/chromium/blob/158.0.8127.108/chrome/browser/performance_manager/policies/discard_eligibility_policy.cc#L37): `kAllowDevtoolsConnectedDiscard` varsayılan kapalıdır (`FEATURE_DISABLED_BY_DEFAULT`); DevTools bağlı sekmeler (`kDevToolsOpen`) tahliye edilmez. Görünür, yeni görünür, sesli, PiP, PDF, WebApp, bildirim izinli, uzantı korumalı, medya yakalayan, Bluetooth/USB bağlı, sabitlenmiş, arka plan etkinlikli ve form/düzenleme görmüş sekmeler korunur.
- [`urgent_page_discarding_policy.cc` L135–L165](https://github.com/chromium/chromium/blob/158.0.8127.108/chrome/browser/performance_manager/policies/urgent_page_discarding_policy.cc#L135-L165): Acil tahliye yalnızca `CriticalPressureThreshold()` veya commit limiti altında çalışır.

### 2.2 Debugger Bağlantısız Uzun Süreli Bekleme Gözlemi (120 sn/kol, 1 Hz, n=1)
[Ham veri](../../benchmarks/phase01/sustained_dwell.json) · [betik](../../benchmarks/phase01/sustained_dwell.mjs). Headed Chrome 158, 20 yerel URL ile CLI üzerinden açıldı; ilk iki kolda debugger bağlı değildi, üçüncü kolda yalnızca MV3 uzantı servis işçisine CDP pipe bağlandı ve 30. saniyede editör dışı 15 sekme tahliye edildi.

|Kol (120 sn, 1 Hz, n=1)|0–120 sn İntegral `M` (MiB)|35–120 sn Kararlı Ort. (MiB)|Tepe (MiB)|Başlangıç → Bitiş (MiB)|Süreç Sayısı|
|---|---:|---:|---:|---:|---:|
|Stock Chrome (CLI, `state=0`)|572,40|566,95|676,25|625,55 → 581,98|25 → 21|
|Memory Saver Max (CLI, `state=2, aggr=2, net_pred=2`)|451,18|446,65|558,03|507,57 → 447,46|21 → 17|
|Proactive Governor (30 sn eşik, 15 tahliye)|353,70 (**−%38,21**)|**311,64** (**−%45,03**)|562,92|562,92 → 312,86|20 → 11|

> [!IMPORTANT]
> **Metodolojik Şerhler (Bağımsız İnceleme Sonrası Düzeltildi):**
> 1. **CPU kazancı geçersizdir:** 30. saniyede 15 süreç kapandığında yaşayan PID toplamı `272,3 ms` gerilediği için (`sample.py` çıkan süreçlerin kümülatif CPU'sunu kaybeder) CPU tasarrufu raporlanmaz.
> 2. **Başlangıç farkı ve süre sınırı:** `Memory Saver Max` kolu `t=0`'da `118 MiB` ve 4 süreç düşük başlamıştır (`net_pred=2` ve CLI sekmelerinde yükleme tamamlama doğrulaması olmaması nedeniyle). 120 sn süre, 2 saatlik Chrome zamanlayıcısını test etmez; yalnızca 2 dk içinde ek tahliye olmadığını gösterir.

---

## 3. Chromium 158 Renderer Bellek Anatomisi (WP2)

[Headed profil](../../benchmarks/phase01/renderer_profile_headed.json) · [Headless profil](../../benchmarks/phase01/renderer_profile_headless.json) · [Profilleyici](../../benchmarks/phase01/profile_renderers.mjs). 5 arketip (`minimal`, `article`, `spa`, `editor`, `canvas`) `Origin-Agent-Cluster: ?1` ile 20 farklı `*.localhost` kökeninde açıldı ve **20/20 ayrı üst-belge renderer PID'si** gözlendi.

### 3.1 Headless vs Headed Gözlemi (Tracing Dahil)
- Headless toplam: `1.281,26 MiB` (33 süreç); Headed toplam: `1.308,29 MiB` (33 süreç). `+27,03 MiB` fark tüm süreç ağacının anlık farkıdır. Her iki koşuda `Tracing.start` nedeniyle `tracing.mojom.TracingService` (`~177,2 MiB`) aktifti; bu yüzden WP3 kıyaslamaları tracing kapalıyken yapıldı.

### 3.2 Arketip Bazlı Renderer Kırılımı (`memory-infra` + macOS `footprint -j`)

|Arketip (Headed Chrome 158)|Aktif `rusage` (MiB)|Gizli 3-Sekme Ort. (MiB)|Mach Tag 14 Dirty / Reclaim (MiB)|Mach Tag 16 Dirty (MiB)|`memory-infra` `malloc` / `v8` / `cc` / `webgl` (MiB)|
|---|---:|---:|---:|---:|---|
|`minimal` (271 B + hazır JS)|16,66|22,56|10,95 / 12,56|2,62|9,82 / 3,36 / 2,50 / —|
|`editor` (form + contenteditable)|26,77|24,76|13,12 / 12,16|2,86|11,73 / 3,36 / 4,31 / —|
|`canvas` (2D + WebGL2 + 3 PNG)|33,08|28,76|14,22 / 17,27|2,88|15,47 / 3,10 / 3,75 / 10,00|
|`article` (3.000 kelime + 800×500 PNG)|34,02|31,26|17,00 / 17,05|5,81|16,23 / 3,36 / 3,75 / —|
|`spa` (2.500 kayıt, Shadow DOM, 1 Hz timer)|40,67|35,41|17,25 / 17,27|10,39|16,46 / 6,43 / 3,75 / —|

- **GPU süreci:** İlk `rusage` anında `181,05 MiB`, sonraki `footprint -j` anında `131,64 MiB` (`IOSurface` 44,39 MiB, `Owned unmapped graphics` 39,59 MiB + 30,0 MiB reclaimable, `Mach Tag 14` 18,17 MiB).
- **Sahiplik notu:** Mach `App-Specific Tag 14 / 16` etiketleri OS VM sınıflamasıdır; `memory-infra` `malloc`/`v8`/`blink_gc` dağılımıyla yüksek korelasyon göstermekle birlikte tek başına kesin alt-sistem sahipliği kanıtı sayılmaz. Yine de her izole renderer sürecinin içerikten bağımsız **~17–23 MiB** sabit taban taşıdığı doğrulanmıştır.

---

## 4. Arka Plan Renderer İndirgeme Deneyleri (WP3, n=5 Tekrar)

[Ham veri](../../benchmarks/phase01/lifecycle_results.json) · [Deney kodu](../../benchmarks/phase01/lifecycle_lab.mjs). Oranlar her tekrarda eşlenmiş `100 × (1 − sonuç / taban)` hesaplanıp 5 tekrarın medyanı alınarak, MiB sütunu ise ayrı medyan olarak verilmiştir.

|Strateji|Sınıf|Medyan Taban → Sonuç (MiB)|Eşlenmiş Toplam / Renderer Tasarruf|Doğrulama ve Kanıt Sınırı|
|---|---|---:|---:|---|
|`E1` Freeze (`setWebLifecycleState('frozen')`)|**E**|814,76 → 807,20|**%0,93 / %0,08**|Tek başına uyanma gecikmesi ölçülmedi|
|`E2` Freeze + GC + Critical Pressure|**E**|814,76 → 769,88|**%5,62 / %6,66**|E1 sonrası sabit sırada; 19/19 JS, 4/4 `notes` korundu; CDP uyanma+sorgu `0,51 / 0,97 ms` (etkileşime hazır olma ve kaydırma kaydı açık)|
|`E2-X` `forciblyPurgeJavaScriptMemory`|**YASAK (K-Kırık)**|—|—|`OomIntervention` nedeniyle V8 yürütme bağlamını bozar (ayrı hata izi arşivlenmedi)|
|`E3` Aynı-Site Konsolidasyon (`--process-per-site`, 5 site / 20 sekme)|**E-Aday**|813,73 → 533,94|**%34,60 / %46,76**|`27 → 12` renderer; OAC yok, durum/iframe/COOP/çökme etki alanı Phase 0.2'de doğrulanmalı|
|`K1a` Korumalı Native Discard (15/19, 4 editör URL türüyle atlandı)|**K**|817,45 → 423,08|**%48,32 / %56,20**|Taban renderer `580,60 MiB`; GPU medyanı `111,27 → 49,75 MiB` (eşlenmiş −%55,29)|
|`K1b` Tüm Arka Plan Discard (19/19)|**K**|817,45 → 341,58|**%58,26 / %69,67**|9 renderer kaldı; kalan 8 sürecin rol dağılımı ayrıca eşlenmedi|
|`K2` Snapshot + Discard + Restore PoC|**K-Hibrit (BLOCKER)**|817,45 → 341,58|**%58,26 / %69,67**|Snapshot `2.672 B` (Node sürecinde, Chrome dışı); `notes` 5/5 enjekte (`0,31–1,80 ms`), JS 0/25; sır dışlama ve sürüm bağlama BLOCKER|

- **Gecikme notu:** K1 geri yükleme süresinde 5 tekrarın p50 medyanı `2.806 ms`, p95 medyanı `3.042,4 ms`, tüm 25 gözlemin p95'i **`3.145,5 ms`**. MV3 uzantı yoklaması, koşullu `chrome.tabs.reload` ve pencere odağı ayrıştırılmadığından bu gecikmenin bileşenleri Phase 0.2 odak-içi UX testinde ayrı ölçülecektir.

---

## 5. Tahminli Sekme Yaşam Döngüsü Simülasyonu (MODELED, 8 Saat)

[Simülatör](../../benchmarks/phase01/predictive_sim.py) · [Sonuçlar](../../benchmarks/phase01/predictive_sim.json). 5 tohum ortalaması; sabit ek bellek, tahliyede sıfır renderer maliyeti ve tek tip `%6,66` temizlik varsayımıyla sentetik iş günü izidir (**gerçek kullanıcı izi değildir**).

|Politika|20 Sekme Tasarruf / Yanlış Tahliye|50 Sekme Tasarruf / Yanlış Tahliye (`≤600sn`)|100 Sekme Tasarruf / Yanlış Tahliye (`≤600sn`)|
|---|---:|---:|---:|
|Stock Chrome|%0,0 / %0,0|%0,0 / %0,0 (0,0)|%0,0 / %0,0 (0,0)|
|Chrome Memory Saver Max (2 saat)|%11,4 / %2,7|%22,1 / %7,3 (1,6)|%31,5 / %10,8 (2,8)|
|Sabit LRU-15dk|%38,9 / %10,5|%51,5 / %27,5 (57,0)|%61,9 / %46,6 (69,4)|
|Sabit LRU-5dk|%45,1 / %24,0|%59,6 / %53,4 (141,8)|%68,9 / %67,8 (116,0)|
|Kademeli Tahminli (`predictive_tiered`)|%36,6 / %9,5|%49,9 / %16,7 (17,8)|%59,9 / %30,1 (32,4)|

- **Model sınırı:** 50 sekmede `≤600 sn` içindeki erken geri dönüş sayısı LRU-15dk'ya göre `57,0 → 17,8` (**−%68,77**) azalmıştır; yanlış tahliye yüzdesi tüm geçiş olaylarına orandır ve skor formülü şu aşamada `total_dwell` alanını kullanmamaktadır.

---

## 6. Chrome'un Ötesine Geçiş ve Hedef Değerlendirmesi

Chrome'un yerleşik optimizasyonlarının ötesine geçilebilecek doğrulanmış mühendislik kaldıraçları: (1) 2 saat yerine yerel tahminli dinamik tahliye eşiği, (2) aynı-site süreç konsolidasyonu (`E3`, cross-site izolasyon testine bağlı), (3) izinli ve güvenlik sertleştirmeli K2 durum koruması ve (4) salt okunur içerik için sıfır-Blink okuyucu modu. **Ancak E3, K2 ve okuyucu kazançları birbirine doğrusal olarak toplanamaz (aynı arka plan baytları iki kez sayılamaz).**

- **%50 Günlük ve %70 İleri RAM Tasarrufu Hedeflerinin Güncel Durumu:** **HENÜZ DOĞRULANMADI (OPEN — Phase 0.2).** Yalnız Class E (sıfır durum kaybı) ile 20–100 farklı kökende %50 hedefine ulaşılabileceğine dair kanıt yoktur (`E2 = %5,62`). K1/K2 tahliye yolu 20 sekmede `%48–58` potansiyel göstermiştir; ancak [kaynak şartnamesindeki](resource-efficiency.md) dengeli günlük ağırlıklar, gerçek web siteleri, tam süreç maliyeti, sıfır kritik veri/sır kaybı ve `%95` güven aralığı alt sınırı henüz geçilmemiştir.
