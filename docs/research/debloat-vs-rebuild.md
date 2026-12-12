> İnceleme öncesi taslak. Sayısal tahminler ve süreç atıfları doğrulanmadı. Karar için kullanmayın.

# Debloat, Fork ve Harici Denetleyici mi, Sıfırdan / Gömülü Tarayıcı İnşası mı?

**Tarih:** 13 Aralık 2026 · **Birincil Araştırmacı:** Gemini · **Durum:** Faz 0 Karar Araştırması (Bağımsız Çapraz Doğrulama Bekliyor)  
**Epistemik Etiketler:** `VERIFIED` (birincil kaynak kodu / resmi doküman / depo kaydı), `MEASURED` (bu depoda ölçülmüş ham veri), `MODELED` (ölçülmüş veriden analitik hesap), `INFERRED` (uzman çıkarımı), `HYPOTHESIS` (doğrulanmamış sav), `NOT RUN` (yerel deney yapılmadı).  
**Temel İç Dayanaklar:** [05-architecture-options.md](05-architecture-options.md) · [06-engine-capability-matrix.md](06-engine-capability-matrix.md) · [09-benchmark-methodology.md](09-benchmark-methodology.md) · [10-benchmark-results.md](10-benchmark-results.md) · [resource-efficiency.md](resource-efficiency.md) · [independent-review.md](independent-review.md) · [summary.csv](../../benchmarks/summary.csv) · [benchmarks/raw/](../../benchmarks/raw/)

---

## 0. Yönetici Özeti ve Temel Yanıt (`INFERRED`)

Bu çalışma, *"Mevcut Chromium tabanlı tarayıcıları güvenli biçimde sadeleştirip (debloat) agresif bellek/yaşam döngüsü yönetimi ve harici Rust denetleyicisiyle çalıştırmak, yeni bir tarayıcı (Rust + GPUI + CEF, Chromium fork'u, Servo/alternatif motor veya adaptif çok motor) inşa etmenin vadettiği bellek/kaynak kazancının %80'ini verebilir mi?"* sorusunu birincil kaynaklar ve depo ölçümleriyle yanıtlar.

1. **RAM %50 / %70 Kazancının %80 Eşiği (`MODELED` / `INFERRED`):**
   - `%50` ana günlük bellek tasarrufu hedefinin `%80` eşiği **`≥%40` net RAM düşüşü**, `%70` ileri hedefin `%80` eşiği **`≥%56` net RAM düşüşüdür**.
   - Bu depodaki `MEASURED` Chrome 158.0.8127.108 süreç ayrıştırması, **tarayıcı arayüz/ana sürecinin (Browser process) toplam belleğin 1 sekmede yalnızca %19,0'unu (57,27 MiB), 20 sekmede %12,1'ini (87,83 MiB), 100 sekmede %8,3'ünü (196,91 MiB) oluşturduğunu** kanıtlamaktadır. Belleğin **%81–92'si Blink + V8 + GPU süreci + Site Isolation** içindedir.
   - Bu nedenle **Rust + GPUI + CEF** (motor olarak yine Chromium kullandığı için) tek başına arayüzü Rust ile yazarak `%50` RAM tasarrufu **üretmez**; aksine M128 sonrası CEF'in Chrome bootstrap zorunluluğu ve OSR kopya yüzeyi nedeniyle düşük sekmede **net `−45` ile `+20 MiB` arasında marj** (yaklaşık sıfır veya negatif fark) üretir.
   - **Çok sekmeli (20–100 sekme) ve reklam yoğun gerçek webde**, **Güvenli Enterprise Debloat + Maksimum Memory Saver + uBlock Origin Lite (veya politikayla sadeleştirilmiş Brave) + Harici Rust Governor (`chrome.tabs.discard` / Native Messaging)** birleşimi, Chromium motoru üzerinde ulaşılabilecek pratik RAM tasarrufunun **%80'inden fazlasını (`~%42–62` toplam düşüş)** yeni bir tarayıcı inşa etmeden yakalayabilir (`MODELED`, Codex doğrulamasına tabi). Ancak bu kazancın büyük bölümü **durum kayıplı sekme boşaltmaya (`discard`)** ve **reklam/izleyici engellemeye** dayanır; aktif/korunan iş yüklerinde (`1–5` temiz sekme, yoğun aktif SPA/WebGL/medya) **hiçbir Chromium tabanlı çözüm** (yeniden inşa dahil) eşdeğer işlevle `%50` düşüş veremez.
   - **Ajan iş yüklerinde** ise en büyük kazanç tarayıcıyı yeniden yazmak değil, **statik okumalarda Chromium'u hiç başlatmamaktır** (Rust HTTP/`html5ever` hızlı yolu + geçici profilli harici Chromium = `E + F1`). Bu yaklaşım statik görevlerde **~%88–95 RAM düşüşü** (`~15–35 MiB` vs `300,6 MiB`) sağlar (`MODELED`).
2. **Eylül 2026 Kırılma Noktası (`VERIFIED`):** Google Chrome, **8 Eylül 2026'da Chrome 153 ile 2 haftalık ana sürüm döngüsüne** geçmiştir (yılda ~26 ana sürüm + haftalık güvenlik yamaları; Extended Stable 8 hafta). Bu değişim, küçük bir ekip için Chromium fork'larının ve özel CEF dağıtımlarının bakım/yama maliyetini **yaklaşık 2 katına** çıkarmıştır.
3. **Nihai Öneri (`INFERRED`):**
   - **Günlük Masaüstü (Kısa–Orta Vade):** **Yeniden inşa etme (NO-REBUILD).** Güvenli Enterprise Politikalarıyla Sadeleştirilmiş Chrome + Maksimum Memory Saver + uBOL (veya politikayla kripto/AI/VPN kapatılmış Brave) + isteğe bağlı hafif Harici Rust Governor kullan.
   - **Ajan / AI Ürünü (Faz 1 Çekirdek):** **`E + F1` mimarisi.** Bağımsız Rust policy broker + sınırlandırılmış HTTP/`html5ever` hızlı yolu + geçici profilli yönetilen harici Chromium (Chrome for Testing / sistem yönetimli kararlı Chromium) + MCP stdio/CLI.
   - **Özel Rust + GPUI + CEF Masaüstü (Faz 2):** **RAM gerekçesiyle yapma.** Yalnızca ürün bağımsızlığı, yerel ajan-insan devir (handoff), güvenilir onay UI'si ve derin kaynak/ağ teşhisi *ürün stratejisi* olarak doğrulanır ve 2 haftalık güvenlik/imza SLA'sı finanse edilirse, OSR yerine **`SetAsChild`** ile `F2` (Sistem WebView) karşısında sınanarak açılmalıdır.
   - **Servo / Ladybird / Çift Render Motoru:** **Açık web için NO-GO (İzleme listesi).**

---

## 1. İncelenen 9 Adayın Karşılaştırmalı Mimari Haritası

Aşağıdaki 9 aday, bu projedeki mevcut [05-architecture-options.md](05-architecture-options.md) ve [06-engine-capability-matrix.md](06-engine-capability-matrix.md) çerçevesiyle hizalanarak bağımsız olarak değerlendirilmiştir:

| # | Aday | Motor / Kabuk | Güncelleme & Yama Modeli (`VERIFIED`) | Reklam Engelleme & MV2 Durumu (`VERIFIED`) | Bellek Kazancı Mekanizması | Birincil Kısıt / Veto Riski |
|---|---|---|---|---|---|---|
| **1** | **Chrome Varsayılan** | Blink/V8 + Chrome Views | Otomatik; 2 haftalık ana sürüm (Chrome 153+, 8 Eyl 2026) + haftalık güvenlik yaması | Yalnız MV3 (`uBOL`); MV2 kurumsal istisnası Chrome 139'da kalktı, CWS MV2 temizliği 31 Ağu 2026'da bitti | Balanced Memory Saver (~4 sa eşik), Intensive Throttling (5 dk → 1/dk) | Telemetri, GenAI/Lens/Preload şişkinliği, varsayılan reklam yükü, Google ürün kontrolü |
| **2** | **Güvenli Debloat Chrome + Max Memory Saver** | Blink/V8 + Chrome Views + OS Enterprise Policy | Chrome ile birebir (0 gün ek yama gecikmesi, tam otomatik) | MV3 `uBlock Origin Lite` (Optimal/Complete) + kurumsal zorunlu yükleme | Policy ile AI/preload/bg kapatma + `MemorySaverModeSavings=2` (~2 sa/basınç) + `uBOL` | Tam MV2 dinamik filtreleme yok; Chrome UI/ajan devri ve derin ürün bağımsızlığı sınırlı |
| **3** | **Ungoogled Chromium** | Blink/V8 (Google servisleri yamalanmış) | **Otomatik güncelleyici yok**; gönüllü derlemeler saatler–günler gecikmeli; harici betik gerekir | Upstream Chromium ile aynı MV3 sınırlaması (ek yama yoksa); CWS kurulumu dolaylı | Google arka plan/telemetri/Safe Browsing yok + Memory Saver | **Safe Browsing yok**, **Widevine DRM yok** (elle çıkarma gerekir), otomatik güncelleme eksikliği |
| **4** | **Brave (Politikayla Debloat)** | Blink/V8 + `brave-core` + `adblock-rust` | Şirket destekli otomatik güncelleyici; Chromium yamalarını genelde saatler–1/2 gün içinde alır | **Yerleşik Rust `adblock-rust`** (Shields) + **seçili MV2 desteği** (`uBO`, AdGuard, NoScript, uMatrix `brave://settings/extensions/v2` üzerinden) | Native ağ/kozmetik reklam engelleme + Memory Saver + Policy ile Crypto/Rewards/Leo/VPN/News kapatma | Varsayılan kurulumda ticari/kripto/AI şişkinliği (policy ile kapatılmazsa); Brave şirket yol haritasına bağımlılık |
| **5** | **Thorium ve Diğer Uygun Fork'lar** | **Thorium** (Blink+AVX/PGO), **Helium** (`imputnet/helium`, ungoogled+MV2), **Cromite** (`uazo/cromite`), kontrast: **LibreWolf/Zen** (Gecko), **Vivaldi** | **Thorium:** 2025 duraklaması + `gz83` katkılı milestone sıçramaları, **haftalar–aylar gecikme riski**, evrensel sessiz güncelleyici yok. **Cromite:** tek geliştirici, macOS resmi derlemesi yok. **Helium:** küçük ekip + MV2 kaynak yaması yükü. **LibreWolf:** hızlı Firefox takibi. | **Helium:** yerleşik özel uBO + MV2 yamaları. **Cromite:** yerleşik adblock + masaüstü MV2. **LibreWolf/Zen:** tam Firefox MV2 `uBO`. **Vivaldi:** MV3 + yerleşik engelleyici. | Thorium derleyici bayrakları CPU hızlandırır, RAM'i ciddi düşürmez. Helium/LibreWolf telemetri+reklam keser. Zen/Vivaldi ağır UI katmanı nedeniyle daha çok RAM tüketir. | Tek/küçük bakım ekibi **bus factor**, 2 haftalık Chrome 153+ döngüsünde CVE yama açığı; Gecko'da web/ajan ekosistemi (CDP) uyumu zayıf |
| **6** | **Chrome + Harici Rust Governor & Agent Daemon** | Debloat Chrome (günlük) + Bağımsız Rust Daemon (Governor + `E+F1` Ajan) | Chrome kendi 0-gün otomatik güncellemesini korur; Rust daemon ayrı güncellenir | Günlük: `uBOL` (veya Brave Shields); Ajan: broker seviyesinde izinli domain + ağ filtresi | Günlükte MV3 `chrome.tabs.discard` + Native Messaging + OS bellek basıncı; ajanda **HTTP/`html5ever` hızlı yolu** + geçici Chromium havuzu | CDP'de doğrudan `discard` yok (MV3 köprü uzantısı gerekir); Chrome 136+ varsayılan profilde CDP kilitli; özel tarayıcı UI'si yok |
| **7** | **Rust + GPUI + CEF** | Blink/V8 (CEF M158 Chrome bootstrap) + Rust GPUI kabuk | **Ekip sorumluluğu:** CEF/Chromium 2 haftalık/8 haftalık güncelleme, macOS/Win helper imzalama, geri dönüş | Uzantı (MV3) CEF'te `NOT RUN` / kapalı; alternatif: ağ katmanında `adblock-rust` (EasyList GPLv3+ lisans incelemesi gerekir) | Özel yaşam döngüsü, sıfır Google telemetrisi/AI, yerleşik ajan/policy broker. **Ancak Chromium motor tabanı aynen kalır.** | **CEF M128+ Alloy bootstrap kaldırıldı**; OSR senkron GPU kopyası maliyeti; IME/AccessKit/Widevine/Passkeys doğrulama yükü; yüksek bakım |
| **8** | **Servo ve Alternatif Motorlar** | **Servo 0.9.0** (Rust/SpiderMonkey/WebRender), **Ladybird** (C++/Rust, Kas 2026 alfa), **Blitz/Stylo**, **WKWebView/WebView2 (`F2`)** | Servo/Ladybird hızlı geliştirme, güvenlik SLA'sı yok; `F2` Sistem WebView'leri OS tarafından yamalanır | Yerleşik eklenti ekosistemi yok / ilkel; ağ katmanı kancası gerekir | Servo/Ladybird/Blitz Chromium'un ağır çok-süreçli mirasını taşımaz; `F2` OS paylaşımlı kütüphanelerini kullanır | **Servo NO-GO:** `create_sandbox` Windows & aarch64'te panic (`7eee18270`). **Ladybird:** Windows yok, erken alfa, kırık siteler. **Blitz:** tam JS/DOM yok. **`F2`:** 2 OS adaptörü + tutarsız CDP/AX |
| **9** | **Adaptif Çok Motorlu Mimari** | **9a (Ajan):** Rust HTTP/`html5ever` + Ephemeral Chromium. **9b (Masaüstü):** Servo/Blitz + CEF | **9a:** tek motor + küçük Rust crate'leri. **9b:** **iki ayrı motor güvenlik takvimi** | **9a:** broker filtrelemesi. **9b:** iki motorda tutarlı engelleme zor | **9a:** statik görevde Chromium açılmaz (%88–95 tasarruf). **9b:** iki motor birlikte açılırsa **net RAM cezası** | **9b veto:** çerez/IDB/SW motorlar arası taşınamaz ([05](05-architecture-options.md)), çift GPU/font/TLS önbelleği, çift bakım |

---

## 2. Birincil Kaynaklara Dayalı Teknik Derin İnceleme

### 2.1 Enterprise Policies ve Güvenli Debloat Sınırı (`VERIFIED`)

Chrome ve Brave, ikili dosyayı yamalamadan (binary patching yapmadan) işletim sistemi düzeyinde kurumsal politikalarla (macOS `/Library/Managed Preferences/*.plist` veya MDM, Windows Registry `HKLM\SOFTWARE\Policies\...`, Linux `/etc/opt/chrome/policies/managed/*.json` veya `/etc/brave/policies/managed/*.json`) ciddi ölçüde sadeleştirilebilir. `corbindavenport/just-the-browser` projesi bu deseni popülerleştirmiştir ([github.com/corbindavenport/just-the-browser](https://github.com/corbindavenport/just-the-browser), [chromeenterprise.google/policies/](https://chromeenterprise.google/policies/)).

**Güvenli Debloat Politikaları (Güvenlik sınırını ZAYIFLATMADAN bellek/CPU/ağ azaltanlar):**
- **Bellek ve Yaşam Döngüsü:**
  - `HighEfficiencyModeEnabled = true` ([Policy](https://chromeenterprise.google/policies/#HighEfficiencyModeEnabled))
  - `MemorySaverModeSavings = 2` (`0`: Moderate, `1`: Balanced, `2`: **Maximum**; yalnızca Memory Saver etkinken çalışır — [Policy](https://chromeenterprise.google/policies/#MemorySaverModeSavings))
  - `TabDiscardingExceptions = [...]` (kritik SPA/form/WebRTC uygulamalarını korumak için — [Policy](https://chromeenterprise.google/policies/#TabDiscardingExceptions))
  - `IntensiveWakeUpThrottlingEnabled = true` (5 dk gizlilik sonrası arka plan zamanlayıcılarını dakikada 1'e kısıtlar; Chromium testlerinde arka plan CPU'da 5 kata kadar azalma — [Policy](https://chromeenterprise.google/policies/#IntensiveWakeUpThrottlingEnabled))
  - `BackgroundModeEnabled = false` (son pencere kapandığında tüm Chrome süreçlerini sonlandırır — [Policy](https://chromeenterprise.google/policies/#BackgroundModeEnabled))
- **Üretken Yapay Zekâ ve Yerel Model Şişkinliğinin Kapatılması:**
  - `GenAiDefaultSettings = 2` (kapsanan tüm Chrome GenAI özelliklerini — Gemini in Chrome, Help Me Write, AI Mode, Lens vb. — kapatır — [Policy](https://chromeenterprise.google/policies/#GenAiDefaultSettings))
  - `GenAILocalFoundationalModelSettings` (yerel LLM/model indirme ve bellekte tutma yükünü engellemek için), `AIModeSettings`, `GeminiSettings`
- **Ağ Ön-Yükleme, Telemetri ve Ticari Bileşenlerin Kapatılması:**
  - `NetworkPredictionOptions = 2` (DNS prefetch / prerender / ön-bağlantı kapalı; boş yere önceden oluşturulan gizli renderer'ları engeller — [Policy](https://chromeenterprise.google/policies/#NetworkPredictionOptions))
  - `MetricsReportingEnabled = false` ([Policy](https://chromeenterprise.google/policies/#MetricsReportingEnabled))
  - `PromotionsEnabled = false`, `ShoppingListEnabled = false`, `SearchSuggestEnabled = false`, Privacy Sandbox reklam politikalarının kapatılması.
- **Brave'e Özgü Ek Debloat Politikaları (`VERIFIED`, `brave://policy` ile doğrulanabilir):**
  - `BraveRewardsDisabled = true`, `BraveWalletDisabled = true`, `BraveVPNDisabled = true`, `BraveAIChatEnabled = false` (Leo AI), `BraveNewsDisabled = true`, `TorDisabled = true` ([Brave Group Policy](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy)).

**GÜVENSİZ Debloat (Kesinlikle Yasak — Kırmızı Çizgi):**
Aşağıdaki "RAM düşürme tüyoları" internette yaygın olsa da bu projenin [08-threat-model.md](08-threat-model.md) ve [performance-backlog.md](performance-backlog.md) güvenlik kapılarını doğrudan ihlal eder:
1. `--no-sandbox` veya sandbox kapatma bayrakları (tam yetki yükseltme açığı).
2. `--disable-site-isolation-trials` / Site Isolation kapatma: Toplam RAM'de yalnızca **~%9–13** tasarruf sağlar (`VERIFIED`: [Chromium Site Isolation](https://new.chromium.org/developers/design-documents/site-isolation/), USENIX/Google Security verisi), ancak Spectre/çapraz site sızıntı sınırını ortadan kaldırır.
3. `--single-process` / `--process-per-site` zorlaması (çökme ve izolasyon ihlali).
4. Otomatik güncellemeyi veya Google Safe Browsing'i eşdeğer koruma olmadan kapatmak (Ungoogled Chromium'daki temel takas).
5. Donanım hızlandırmayı (`--disable-gpu`) körlemesine kapatmak (GPU belleğini azaltabilir ama CPU yazılım rasterizasyonuna geçerek pil/ısı/kare süresini bozar).

---

### 2.2 CDP, Freeze/Discard Mekanikleri ve Harici Rust Governor Sınırları (`VERIFIED`)

Harici bir Rust denetleyicisinin (Aday 6) mevcut bir Chrome örneğini yönetmek için karşılaşacağı **dört sert teknik gerçek** birincil kaynak kodundan doğrulanmıştır:

1. **Chrome 136+ Uzaktan Hata Ayıklama Kilidi (`VERIFIED`):** Chrome 136'dan itibaren `--remote-debugging-port` ve `--remote-debugging-pipe` anahtarları **varsayılan kullanıcı profil dizininde (`Default User Data Dir`) kesinlikle yoksayılır** ([developer.chrome.com/blog/remote-debugging-port](https://developer.chrome.com/blog/remote-debugging-port)). App-Bound Encryption sonrası bilgi hırsızlarına karşı getirilen bu önlem, harici bir daemon'un kullanıcının mevcut kişisel Chrome profiline doğrudan CDP ile bağlanmasını engeller; **özel `--user-data-dir`** (veya `Chrome for Testing`) zorunludur. Bu bulgu, [08-threat-model.md](08-threat-model.md) belgesindeki *"kişisel profil CDP'ye açılmaz"* kuralıyla tamamen örtüşmektedir.
2. **CDP'de `Target.discardTab` Yoktur (`VERIFIED`):**
   - CDP'nin `Page` alanında `Page.setWebLifecycleState({ state: "frozen" | "active" })` metodu vardır (`content/browser/devtools/protocol/page_handler.cc` içindeki `PageHandler::SetWebLifecycleState` — [Chromium source](https://chromium.googlesource.com/chromium/src/+/HEAD/content/browser/devtools/protocol/page_handler.cc)).
   - Ancak **dondurma (`freeze`)** ile **boşaltma (`discard`)** farklıdır ([Page Lifecycle API](https://developer.chrome.com/docs/web-platform/page-lifecycle-api), [freezing_policy.cc](https://chromium.googlesource.com/chromium/src/+/HEAD/components/performance_manager/freezing/freezing_policy.cc)): `frozen` durumu JS zamanlayıcılarını/CPU kullanımını durdurur ama **renderer sürecini ve JS/DOM heap belleğini canlı tutar**.
   - Renderer sürecini gerçekten sonlandırıp RAM'i geri alırken sekmeyi sekme çubuğunda tutan gerçek boşaltma (`TabLifecycleUnit::DiscardTab` — [tab_lifecycle_unit.cc](https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/resource_coordinator/tab_lifecycle_unit.cc)) **doğrudan CDP üzerinden çağrılamaz**. CDP'deki `Target.closeTarget` sekmeyi tamamen kapatır.
   - **Çözüm Mimarisi (`INFERRED`):** Harici Rust Governor'ın günlük tarayıcıda gerçek `discard` uygulayabilmesi için **iki parçalı köprü** gerekir:
     - İnce bir **MV3 Uzantı** (`chrome.tabs.discard(tabId)` — [Chrome Tabs API](https://developer.chrome.com/docs/extensions/reference/api/tabs)) +
     - **Native Messaging** (`stdin/stdout` 32-bit uzunluk önekli JSON, `allowed_origins` ile kilitli — [Native Messaging Docs](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)) üzerinden Rust daemon'a bağlanma.
     - Rust daemon OS bellek basıncını (macOS `dispatch_source_memorypressure`, Windows Job/GlobalMemoryStatusEx, Linux cgroup v2 `memory.high`), sekme dönüş sıklığını ve kullanıcı koruma kurallarını (ses/form/WebRTC/aktif sekme) değerlendirip MV3 uzantıya hangi `tabId`'yi boşaltacağını iletir.
3. **CDP + Discarded/Frozen Sekme Kilitlenme Hatası (`VERIFIED`):** Chrome'un Memory Saver'ı bir sekmeyi boşalttığında (`pid: 0`) veya dondurduğunda, o hedefe `Network.enable`, `Page.enable` veya `Runtime.enable` gönderen CDP/MCP istemcileri yanıt alamayıp **zaman aşımına uğrar** (`ChromeDevTools/chrome-devtools-mcp` Issue #1230, #1921, #3580 — [github.com/ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp)). Otomasyon/governor katmanı, hedefleri uyandırmadan önce `Target.activateTarget` çağırmak veya boşaltılmış hedefleri atlamak zorundadır.
4. **Memory Saver Zaman Eşikleri (`VERIFIED`):** Chromium `components/performance_manager/public/user_tuning/prefs.h` ([source](https://chromium.googlesource.com/chromium/src/+/HEAD/components/performance_manager/public/user_tuning/prefs.h)) ve [memory_saver_mode_policy.h](https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/performance_manager/policies/memory_saver_mode_policy.h) içinde `MemorySaverModeAggressiveness` üç düzey tanımlar: `kConservative` (Moderate, ~6 saat taban), `kMedium` (Balanced, ~4 saat taban) ve `kAggressive` (Maximum, ~2 saat taban + proaktif bellek basıncı sezgisi; `kDefaultMemorySaverModeTimeBeforeDiscardInMinutes = 120`). Yani Chrome'un yerleşik *Maximum* modu dahi kısa süreli (ör. 10–30 dakikalık) yoğun sekme patlamalarında yeterince hızlı tepki vermeyebilir; harici bir Rust + MV3 governor'ın asıl fark yaratacağı yer **dakikalar ölçeğinde öngörülü/basınç güdümlü koruma ve boşaltma**dır (`HYPOTHESIS`).

---

### 2.3 Reklam ve İzleyici Engelleme: MV2, MV3, Native Rust ve RAM Etkisi (`VERIFIED` / `INFERRED`)

- **MV2 Kapanışı (`VERIFIED`):** Google, Chrome 138'i kurumsal MV2 desteğinin son sürümü yapmış, **Chrome 139'da `ExtensionManifestV2Availability` politikasını kaldırmış** ve **31 Ağustos 2026'da** kalan tüm MV2 eklentilerini Chrome Web Store'dan tamamen silmiştir.
- **uBlock Origin (MV2) vs uBlock Origin Lite (MV3) (`VERIFIED`):**
  - `uBO` (MV2), `webRequestBlocking` ile dinamik filtreleme, kozmetik prosedürel seçiciler, dinamik güvenlik duvarı ve anlık liste güncellemesi sunar; ancak sürekli çalışan bir arka plan betiği/süreci tutar (~30–90 MiB tipik maliyet; [github.com/gorhill/uBlock](https://github.com/gorhill/uBlock)).
  - `uBOL` (MV3), tamamen `declarativeNetRequest` kurallarıyla çalışır; filtreleme doğrudan Chromium motoru içinde yürütülür ve **boşta/gezinme sırasında kalıcı arka plan service worker'ı çalıştırmaz** (sıfıra yakın arka plan RAM/CPU yükü; [github.com/uBlockOrigin/uBOL-home](https://github.com/uBlockOrigin/uBOL-home)). Bedeli: dinamik filtreleme yok, özel kozmetik filtreler izin moduna (`Basic` / `Optimal` / `Complete`) bağımlı ve liste güncellemeleri uzantı mağaza sürümüne bağlı.
- **Brave `adblock-rust` ve MV2 İstisnası (`VERIFIED`):** Brave, Rust ile yazılmış açık kaynaklı `adblock-rust` motorunu ([github.com/brave/adblock-rust](https://github.com/brave/adblock-rust), MPL-2.0, `0.13.7`) doğrudan ağ/tarayıcı katmanına gömer (eklenti IPC darboğazı olmadan ağ, kozmetik ve scriptlet engelleme). Ayrıca kendi altyapısından `uBlock Origin`, `AdGuard`, `NoScript` ve `uMatrix` için MV2 desteğini sürdürür (`brave://settings/extensions/v2`). Ancak Shields + uBO'yu aynı anda çalıştırmak çift CPU yükü üretir.
- **Helium & Cromite & Gecko (`VERIFIED`):** `imputnet/helium` ([github.com/imputnet/helium](https://github.com/imputnet/helium)) kaynak yamalarıyla MV2'yi koruyup özelleştirilmiş uBO ile gelir; `uazo/cromite` ([github.com/uazo/cromite](https://github.com/uazo/cromite)) yerleşik engelleyici ve masaüstü MV2 desteği sunar; Firefox/LibreWolf/Zen ise Gecko üzerinde tam MV2 uBO çalıştırır.
- **CEF / Özel Tarayıcıda Reklam Engelleme (`INFERRED`):** `adblock-rust` (MPL-2.0) Rust çekirdeğine gömülebilir ([03-upstream-inventory.md](03-upstream-inventory.md)), ancak filtre listelerinin kendisi (`EasyList`, **GPLv3+ / CC-BY-SA 3+**) dağıtım lisansı uyumu, imzalı liste güncelleme boru hattı ve site kırılma (false positive) desteği gerektirir (`40–100 saat` PoC + motor güncellemesi başına `>16 saat` bakım — [performance-backlog.md](performance-backlog.md), R13).

---

### 2.4 Güvenlik, 2 Haftalık Güncelleme Döngüsü ve Web Uyumluluğu (`VERIFIED`)

**Kritik 2026 Olgusu:** Google, **8 Eylül 2026'da Chrome 153 ile 4 haftalık döngüden 2 haftalık ana sürüm döngüsüne geçmiştir** (Extended Stable 8 hafta kalmıştır). Bunun ekosistemdeki pratik sonucu ağırdır:

| Boyut | Chrome / Debloat Chrome | Brave | Ungoogled Chromium | Thorium | Helium / Cromite | Rust + GPUI + CEF | Servo / Ladybird |
|---|---|---|---|---|---|---|---|
| **0-gün / N-gün Yama Gecikmesi** | **0 gün** (referans) | Saatler–2 gün (otomatik) | Saatler–günler (**manuel/harici betik**) | **Haftalar–aylar** (2025 duraklaması, `gz83` milestone sıçramaları) | Günler–haftalar (küçük ekip / tek geliştirici) | **Ekibin SLA'sına bağlı** (CEF stable sürüm + derleme + imzalama: genelde 2–14 gün) | Kararlı güvenlik SLA'sı yok |
| **Sandbox Bütünlüğü** | Tam (Site Isolation + OS sandbox) | Tam | Tam (Safe Browsing kapalı) | Tam (ancak eski CVE riski) | Tam (Cromite macOS yok) | **Koşullu:** Win `bootstrap.exe` + imzalı Mac helper kanıtlanmazsa sessizce kapanabilir ([06](06-engine-capability-matrix.md)) | **Servo NO-GO** (Win/aarch64 `create_sandbox` panic); Ladybird alfa |
| **Widevine DRM & Medya Codec** | Tam (H.264/AAC/VP9/AV1/Widevine) | Tam (opt-in Widevine) | **Widevine yok** (elle çıkarma gerekir) | Geniş codec (HEVC/JXL dahil), Widevine sınırlı | Sınırlı / elle yapılandırma | **Kapalı / ayrı lisans** (H.264/AAC/Widevine dağıtım hakları gerekir — [06](06-engine-capability-matrix.md)) | Kısmi / DRM yok |
| **Passkeys (WebAuthn), WebGPU, Anti-Bot/TLS** | %100 referans | %98+ (Shields agresif modda nadir kırılma) | %95+ (Google OAuth/Sync yok) | %95+ (eski sürümde anti-bot/site uyarısı) | %95+ (Cromite anti-fingerprint kırılmaları) | WebAuthn/PDF/ekran paylaşımı/eklenti **her OS'te ayrı kabul gerektirir** | Erken / yaygın SPA & anti-bot kırılması |

---

### 2.5 Ürün Bağımsızlığı, AI / Ajan Yetenekleri ve Portfolyo Konumlandırması (`INFERRED`)

Debloat edilmiş Chrome veya Brave **bellek ve gizlilik** sorunlarının büyük bölümünü çözse de **dört stratejik alanı çözemez**:

1. **Platform Bağımsızlığı (Google / Brave Kontrolü):** Google Chrome'da MV3, Privacy Sandbox, GenAI varsayılanları ve Chrome 136+ debugging kısıtlamaları tek taraflıdır; yarın bir kurumsal politikanın kaldırılması (`ExtensionManifestV2Availability` örneğinde görüldüğü gibi) tüm sadeleştirme katmanını bozabilir. Brave'de ise tarayıcının ticari yönü (kripto/Rewards/Leo/VPN) şirket kararlarına bağlıdır.
2. **Ajan-Doğal Güvenlik ve Onay Mimarisi (`08-threat-model.md`, `11-ui-ux-and-design-system.md`):** Mevcut hiçbir tüketici tarayıcısı; (a) oturum bazlı **ağ çıkış (egress) / SSRF / DNS-rebinding politikasını** tüm iframe/WebSocket/worker'larda zorunlu kılan yerel policy broker'a, (b) web yüzeyinin örtemeyeceği **güvenilir yerel onay penceresine**, (c) tek kullanımlık `document_epoch` bağlı eylem yetkisine (`UNKNOWN_EFFECT` tekrar engeli) ve (d) ajan ile insan arasında **geçici profil içinde canlı görünür devir (`handoff`)** akışına sahip değildir.
3. **Ajan Maliyet Optimizasyonu (`02-landscape-and-competitors.md`, `10-benchmark-results.md`):** Mevcut ajan araçları (`Playwright MCP`, `agent-browser`, `Chrome DevTools MCP`, `browser-use`) her görevde tam tarayıcı oturumu açar veya kişisel profile aşırı geniş yetki verir (`BrowserOS`). **Ancak dikkat:** Bu farkı yaratmak için **masaüstü tarayıcıyı sıfırdan yazmak şart değildir!** Bağımsız bir **Rust Ajan Daemon + MCP/CLI + HTTP/`html5ever` hızlı yolu + geçici profilli yönetilen Chromium (`E + F1`)**, ürün bağımsızlığının ve AI farklılaşmasının **en yüksek değerli kısmını** 10 kat düşük bakım maliyetiyle sunar.
4. **Portfolyo Konumlandırması (`INFERRED`):** Küçük bir açık kaynak ekibin "Chrome'dan daha az RAM yiyen genel amaçlı günlük tarayıcı" iddiasıyla pazara girmesi **yüksek başarısızlık riskli bir kırmızı okyanus**tur (çünkü Chromium motoru altındaki RAM tavanı fiziksel olarak dar, 2 haftalık yama takibi ise acımasızdır). Buna karşılık **yerel, çevrimdışı-öncelikli, sıfır-güven politikasına sahip Ajan Tarayıcı Broker + Kaynak Denetleyicisi** (Anafor gibi istemcilerle doğrudan bütünleşen; [01-product-requirements.md](01-product-requirements.md)) savunulabilir, benzersiz ve sürdürülebilir bir portfolyo konumudur.

---

### 2.6 Geliştirme ve Bakım Maliyeti Karşılaştırması (`INFERRED` / `VERIFIED`)

[13-roadmap-and-costs.md](13-roadmap-and-costs.md) verileri ve 8 Eylül 2026 Chrome 153 **2 haftalık sürüm döngüsü** dikkate alındığında (tek kıdemli geliştirici eşdeğeri):

| Aday | İlk Kurulum / MVP Eforu | Sürekli Yıllık Bakım (26 Chrome sürümü/yıl varsayımıyla) | CI / Altyapı & İmza Yükü | Ekip Eşiği |
|---|---|---|---|---|
| **2. Güvenli Debloat + Max Memory Saver** | 8–24 saat (macOS `.plist`, Win `.reg`/GPO, Linux JSON + dokümantasyon) | 16–40 saat/yıl (kalkan/değişen policy takibi) | Sıfır derleme, sıfır kod imzalama | 1 kişi (yarı zamanlı) |
| **4. Brave + Debloat Politikaları** | 8–24 saat | 16–40 saat/yıl | Sıfır derleme | 1 kişi (yarı zamanlı) |
| **6. Debloat Chrome + Harici Rust Governor & `E+F1` Ajan Daemon** | **280–540 saat** (Faz 1 ajan alpha + MV3 discard köprüsü + Native Messaging — [13](13-roadmap-and-costs.md)) | 160–320 saat/yıl (CDP/MV3/policy uyumu; tarayıcı yaması OS/Google'da) | Yalnız küçük Rust binary'si imzalama | 1–2 geliştirici |
| **7. Rust + GPUI + CEF (Tam Masaüstü + Ajan)** | **1.400–3.060 saat** (Faz 0–4 — [13](13-roadmap-and-costs.md)) | **600–1.400+ saat/yıl** (yılda 6–26 CEF/Chromium yükseltmesi, macOS/Win helper imzalama, sandbox/IME/AX regresyonu) | Yüksek (2 OS build runner, imzalama sertifikaları, 140–371 MB arşiv dağıtımı) | Min. 3–5 tam zamanlı |
| **5 (Özel Chromium Fork)** | 2.000–4.000+ saat | **1.500–3.000+ saat/yıl** (Chromium rebase cehennemi; Thorium'un 2025 duraklaması canlı kanıt) | Çok yüksek (devasa derleme çiftliği, 100+ GB disk/RAM) | Min. 5–10 tam zamanlı |
| **8/9b. Servo / Ladybird / Çift Motor Masaüstü** | 3.000+ saat (sandbox + web uyumu tamamlanmadan üretime çıkılamaz) | Çok yüksek (iki güvenlik takvimi + motor katkısı) | Çok yüksek | Kurumsal/vakıf düzeyi |

---

## 3. Ölçülmemiş Maliyetlerin Açık Analitik Hesabı (`MEASURED` + `MODELED`)

Bu bölüm, mevcut [10-benchmark-results.md](10-benchmark-results.md) deneylerinde henüz ölçülmeyen (`NOT RUN`) üç kritik bileşeni — **Rust kabuk marjı**, **çift motor maliyeti** ve **grafik IPC/OSR maliyeti** — mevcut ham süreç verilerinden (`benchmarks/raw/*.jsonl`) türeterek açıkça hesaplar.

### 3.1 Mevcut Chrome 158 Süreç Düzeyi Bellek Ayrıştırması (`MEASURED`)

[benchmarks/raw/](../../benchmarks/raw/) içindeki 5 tekrarlı ham `rusage_info_v2` kayıtlarından (Chrome 158.0.8127.108 headless, macOS arm64) kök süreç (`Browser` — en küçük PID), en büyük alt süreç (`GPU`), toplam süreç sayısı ve sekme başına eğim doğrudan çıkarılmıştır:

| Mod | Sekme (`n`) | Toplam Footprint Medyanı (MiB) | Kök `Browser` Süreci (MiB) | `Browser` Payı (%) | En Büyük Alt Süreç `GPU` (MiB) | Süreç Sayısı |
|---|---:|---:|---:|---:|---:|---:|
| `active` | 1 | 300,62 | **57,27** | **%19,0** | 105,17 | 11 |
| `active` | 5 | 402,50 | 63,99 | %15,9 | 123,95 | 15 |
| `active` | 10 | 528,10 | 74,75 | %14,2 | 145,25 | 20 |
| `active` | 20 | 726,76 | **87,83** | **%12,1** | 143,22 | 30 |
| `active` | 50 | 1.346,56 | 127,33 | %9,5 | 152,58 | 60 |
| `active` | 100 | 2.379,78 | **196,91** | **%8,3** | 174,70 | 110 |
| `media` | 100 | 2.673,00 | 208,42 | %7,8 | **262,45** | 110 |
| `webgl` | 100 | 2.694,74 | 196,17 | **%7,3** | **435,49** (%16,2) | 110 |

- **Sabit Taban ($F$) ve Sekme Eğimi (`MEASURED`):** `active` modunda 20→100 sekme eğimi **`20,66 MiB/sekme`** (bunun `~1,41 MiB/sekme`'si `Browser` sürecindeki `WebContents`/Mojo/FrameTree büyümesi, `~0,4 MiB/sekme`'si `GPU`, `~18,9 MiB/sekme`'si yeni renderer sürecidir). Örtük sabit taban $F \approx \mathbf{313,5\text{ MiB}}$ (1 içerik + 1 boş hedef + Browser + GPU + Network/Storage/Utility).
- **Kapatma/Geri Yükleme Histerezisi (`MEASURED`, [restore.jsonl](../../benchmarks/raw/restore.jsonl)):** 20 sekme (`735,38 MiB`, Browser `90,49 MiB`, GPU `145,59 MiB`, 30 süreç) → 19 sekme kapatılınca (`320,87 MiB`, Browser **`85,58 MiB`**, GPU `97,56 MiB`, 11 süreç) → tümü geri açılınca (`729,99 MiB`, Browser **`94,38 MiB`**, GPU `139,49 MiB`). Dikkat: 19 sekme kapanınca renderer'lar `~361,5 MiB` ve GPU `~48,0 MiB` serbest bırakırken, **Browser süreci yalnızca `4,91 MiB` küçülmüştür**.

### 3.2 "Rust Marjı" Hesabı: UI Kabuğunu Rust+GPUI ile Yazmak Ne Kadar RAM Kurtarır? (`MODELED`)

Birçok yeniden inşa savının gizli varsayımı *"Chrome C++/ağır UI kullanıyor, Rust+GPUI çok hafif olacak"* düşüncesidir. Yukarıdaki `MEASURED` veriler bu savın üst sınırını matematiksel olarak çürütür:

$$\Delta M_{\text{Rust-UI}} = M_{\text{Chrome-UI-katmanı}} - M_{\text{GPUI+Rust+Köprü}}$$

1. **Kesilebilecek Brüt Alan (`M_Chrome-UI-katmanı`):**
   - Headless Chrome'da `Browser` süreci 1 sekmede **57,27 MiB**'dir. Headed (masaüstü pencereli) Chrome'da Views/Aura/Omnibox/Extensions/Sync/GenAI UI bileşenlerinin ek yükü tipik olarak **`+30` ile `+70 MiB`** aralığındadır (`MODELED`, yerel ölçüm `NOT RUN`).
   - Ancak CEF **M128 sonrası eski Alloy bootstrap'ini kaldırmış**, küresel **Chrome bootstrap** mimarisine geçmiştir (`VERIFIED`). Yani CEF kullanıldığında Chromium'un `Browser` süreci (`content::BrowserMainLoop`, `WebContents`, Mojo IPC, Network Service, Storage, PartitionAlloc, per-tab `~1,41 MiB/sekme` büyüme) **aynen çalışmaya devam eder**!
   - Dolayısıyla Rust+GPUI'nin kesebileceği brüt alan, yalnızca Chrome'un masaüstü UI katmanıdır: **`~25–65 MiB`** (headless'ta `~10–20 MiB`).
2. **Eklenen Rust+GPUI Maliyeti (`M_GPUI+Rust+Köprü`):**
   - GPUI (`0.3.0`, Apache-2.0) kendi GPU bağlamını (macOS Metal / Windows DirectX 12 / Vulkan), kendi glif/font atlasını, kendi metin şekillendirme (CoreText/DirectWrite) önbelleğini, `AccessKit` erişilebilirlik ağacını, `tokio` async çalışma zamanını, `rusqlite` veritabanını ve `cef-rs` FFI/IPC tamponlarını bellekte tutar.
   - Tipik bir GPUI penceresi + Rust broker tabanı **`~35–85 MiB`** fiziksel footprint tüketir (`MODELED`, `NOT RUN` — Codex doğrulama kalemi `B-07`).
3. **Net Rust Kabuk Marjı Sonucu (`MODELED`):**
   - **1 sekme (headed karşılaştırma, ~360 MiB referans):** Brüt kazanç `25–65 MiB` eksi GPUI maliyeti `35–85 MiB` = **`−60 MiB` ile `+30 MiB` arası** (yani **`−%17` ile `+%8`**; ortalama yaklaşık **nötr / hafif negatif**).
   - **20 sekme (~780–1.500 MiB gerçek web):** Net etki **`−%4` ile `+%2`** (gürültü sınırında).
   - **100 sekme (~2.400–6.000 MiB):** Net etki **`<%1`**.
   - **Kritik Sonuç:** *Rust+GPUI+CEF'te bellek tasarrufu Rust UI'dan değil, yalnızca Chromium içine sokulabilen/etrafına sarılabilen yaşam döngüsü, reklam engelleme ve eşzamanlılık politikalarından gelebilir — bunların neredeyse tamamı harici governor + policy ile zaten yapılabilir.*

### 3.3 Çift Motor Maliyeti Hesabı (`MODELED`)

İki farklı "çok motorlu" tasarım sıklıkla karıştırılır; maliyetleri taban tabana zıttır:

#### Senaryo A — Ajan Hızlı Yolu: Rust HTTP/`html5ever` + İsteğe Bağlı Ephemeral Chromium (`E + F1`)
- **Statik görevde (Chromium hiç başlatılmaz):** Rust broker + `tokio`/`reqwest`/`rustls`/`html5ever`/`scraper` işçisi = **`~15–35 MiB`**.
- **Referans (1 sekmeli Chrome `MEASURED` = `300,62 MiB`):** Net tasarruf **`~266–286 MiB` (`%88,4–%95,0`)**.
- **Fallback tetiklendiğinde (JS/SPA/challenge saptandı):** Ek bellek yükü yalnızca `~15–35 MiB` (`+%5–11`), ek gecikme `+150–600 ms` (ilk HTTP denemesi + Chromium başlatma).
- **Kırılma Noktası (Break-even):** Statik görev payı $p$, fallback ek maliyeti oran olarak $\epsilon \approx 0,10$ ise net tasarruf:
  $$S_{\text{ajan}} \approx p \cdot 0,90 - (1 - p) \cdot 0,10 = p - 0,10$$
  Yani iş yükünün **%11'inden fazlası** statik HTTP ile çözülebildiği anda net pozitif kazanç başlar; **%60 statik** karışımında **`~%50`**, **%80 statik** karışımında **`~%70`** net RAM tasarrufu üretir (`MODELED`).

#### Senaryo B — Masaüstü Çift Render Motoru: Servo / Blitz + CEF (`B` / `D` Adayları)
Kullanıcı aynı tarayıcı oturumunda hem basit siteleri (Servo/Blitz) hem modern web uygulamalarını (Gmail, GitHub, Figma, banka → CEF) açtığında her iki motor da canlı kalır:
- **CEF Tabanı (1 aktif SPA):** `~300–360 MiB` (Browser + GPU + Network + 1 Renderer)
- **İkinci Render Motoru Tabanı (Servo + SpiderMonkey + WebRender + Constellation veya Blitz + Vello + JS VM):** `~120–240 MiB` (`MODELED`, `NOT RUN`)
- **Çoğaltılan Sistem Önbellekleri (2× GPU shader/pipeline önbelleği, 2× sistem font/glif atlası, 2× TLS/DNS/HTTP bağlantı havuzu, 2× medya/görsel dekoder):** **`+40–90 MiB`**
- **Toplam Çift Motor Cezası:** **`+160` ile `+330 MiB` ek taban maliyeti** (tek sekmeli Chrome'a göre **`+%53` ile `+%110` DAHA FAZLA RAM**!).
- **Başabaş Noktası:** İkinci motorun sekme başına maliyeti CEF'ten $\Delta m$ kadar düşük olsa bile (ör. `10 MiB/sekme` yerine `20 MiB/sekme`, yani $\Delta m = 10\text{ MiB}$), yalnızca `+160–330 MiB` çift taban cezasını amorti etmek için **aynı anda en az `16–33` adet aktif, boşaltılmamış, tamamen statik/Servo-uyumlu sekmenin** açık kalması gerekir (`MODELED`). Oysa bu 16–33 sekme arka plandaysa zaten tek motor + `discard` ile **`0 MiB`** renderer maliyetine indirilebilir! Üstelik çerez/IDB/Service Worker motorlar arası taşınamaz ([05-architecture-options.md](05-architecture-options.md)).

### 3.4 Grafik IPC ve CEF OSR Maliyeti Hesabı (`VERIFIED` Mekanik + `MODELED` Sayısal Bütçe)

[06-engine-capability-matrix.md](06-engine-capability-matrix.md) ve CEF M124+ kaynak davranışına göre (`VERIFIED`): CEF `OnAcceleratedPaint` geri çağrısında Chromium'un sahip olduğu paylaşımlı doku havuzu (`IOSurface` / `D3D11` shared handle) geri dönüşten hemen sonra Chromium tarafından geri dönüştürülür. Bu nedenle **GPUI/wgpu embedder'ı callback dönmeden önce senkron bir GPU-to-GPU (veya CPU) kopya yapmak zorundadır.**

Tek bir RGBA8 (`4 bayt/piksel`) çerçeve tamponunun ham boyutu $B_{\text{frame}} = W \times H \times 4$:

| Çözünürlük / Ölçek | Tek Kare Boyutu ($B_{\text{frame}}$) | OSR Ek Yüzey Belleği (+2 ile +4 Tampon, Pencere Başına) | GPU Kopya Bant Genişliği (Oku+Yaz = $2 \times B_{\text{frame}} \times \text{Hz}$) | Tahmini Ek Kare Gecikmesi |
|---|---:|---:|---:|---:|
| **1280×800 @1x** (standart) | 3,91 MiB | **+7,8 – +15,6 MiB** | 60 Hz: 0,47 GB/s · 120 Hz: 0,94 GB/s | GPU: +0,3–1,0 ms · CPU `OnPaint`: +4–12 ms |
| **2560×1600 @2x** (MacBook Retina) | **15,63 MiB** | **+31,3 – +62,5 MiB** | 60 Hz: **1,88 GB/s** · 120 Hz: **3,75 GB/s** | GPU: +0,6–2,0 ms · CPU `OnPaint`: +12–30 ms |
| **3840×2160 @2x/4K** (harici ekran) | **31,64 MiB** | **+63,3 – +126,6 MiB** | 60 Hz: **3,80 GB/s** · 120 Hz: **7,59 GB/s** | GPU: +1,0–3,0 ms · CPU `OnPaint`: +25–60 ms |

- **Mimari Sonuç (`MODELED` / `INFERRED`):**
  - Apple Silicon gibi **Birleşik Bellek (`hasUnifiedMemory`, [resource-efficiency.md](resource-efficiency.md))** sistemlerinde bu ek VRAM yüzeyleri **doğrudan sistem RAM'inden (`phys_footprint`)** düşülür! 2 adet 4K/Retina pencere açıldığında sırf CEF OSR doku kopyalama havuzu **`+60` ile `+250 MiB`** ek bellek ve video/kaydırma sırasında sürekli GPU bant genişliği tüketir.
  - **`SetAsChild` (yerel `NSView` / `HWND`)** yolu bu doku kopyasını sıfırlar (0 ek blit, 0 ek OSR tamponu), ancak GPUI katmanlarının web içeriğinin üzerine çizilmesi (overlay/modal/komut paleti/z-order), kırpma ve çoklu monitör DPI geçişlerinde platforma özgü pencere hiyerarşisi sorunları doğurur ([06-engine-capability-matrix.md](06-engine-capability-matrix.md)).

---

## 4. RAM %50 / %70 Kazancının %80 Eşiği Analizi (`MEASURED` + `MODELED`)

[resource-efficiency.md](resource-efficiency.md) karar kuralına göre teorik üst sınır:
$$S_{\max} = \frac{R - H}{F + L + R}$$
burada $F$ sabit motor/sistem tabanı, $L$ korunması zorunlu canlı içerik (aktif sekme, medya/ses, WebRTC, form, sabitlenmiş sekme), $R$ geri kazanılabilir bellek (soğuk arka plan sekmeleri + engellenen reklam/izleyiciler + kapatılan AI/preload/telemetri), $H$ yeni yönetim/uzantı maliyetidir.

**Sınanan Karar Eşikleri:**
- **`%50` Ana Hedefin `%80` Eşiği:** Net tasarruf $S \ge \mathbf{\%40,0}$ (Referans Chrome'un en fazla `%60`'ı)
- **`%70` İleri Hedefin `%80` Eşiği:** Net tasarruf $S \ge \mathbf{\%56,0}$ (Referans Chrome'un en fazla `%44`'ü)

| İş Yükü Profili | Referans Chrome (Varsayılan) | Debloat Chrome + Max Saver + uBOL | Debloat Brave (`adblock-rust` + Max Saver) | Debloat Chrome + Harici Rust Governor (`MV3 discard` + `E+F1`) | Rust + GPUI + CEF (Tek Motor) | `%50`'nin `%80` Eşiği (`≥%40`) Debloat/Governor ile Geçilir mi? | `%70`'in `%80` Eşiği (`≥%56`) Debloat/Governor ile Geçilir mi? |
|---|---|---|---|---|---|---|---|
| **1. Düşük Sekme (1–5 temiz sekme, reklamsız)** | `301–403 MiB` (`MEASURED` headless) | `%5–18` (`E`/`K`) | `%5–18` (`E`/`K`) | `%8–25` (4/5 sekme discard `K`) | `−%10` ile `+%15` | **HAYIR** ($F \approx 300\text{ MiB}$ baskın; CEF de geçemez) | **HAYIR** (Chromium tabanı fiziksel engel) |
| **2. 20 Sentetik Sekme (1 aktif + 19 boşaltılmış)** | `735,4 MiB` (`MEASURED`, [restore.jsonl](../../benchmarks/raw/restore.jsonl)) | `~%0` (1 sn, `MEASURED` `saver2`) → **%50–56** (>2 sa eşik sonrası `MODELED`, `K`) | **%50–56** (>2 sa sonrası `MODELED`, `K`) | **%54–56** (dakikalar içinde agresif discard, `MEASURED` taban `%56,06`, `K`) | **%52–58** (aynı discard ile, `K`) | **EVET (`K`)** — ama **95/95 geçici JS durumu kaybolur!** | **SINIRDA EVET (`K`, ~%56)** — durum kayıplı |
| **3. Gerçekçi Günlük Çoklu Sekme (20–100 sekme, reklamlı web + SPA, %70–85 arka plan)** | `2.500–6.000 MiB` (`MODELED` real-web) | **%40–58** (uBOL ~%15–25 + Debloat ~%5–10 + Max Saver ~%25–35, `K`) | **%45–62** (`adblock-rust` ~%20–30 + Debloat ~%5–10 + Max Saver ~%25–35, `K`) | **%48–65** (hızlı akıllı discard + uBOL/Brave + OS basınç, `K`) | **%48–66** (marjinal ek kazanç `<%2–5`, `K`) | **EVET (`MODELED`)** — Chromium tavanının **>%85–95'ini** yeniden inşa olmadan yakalar | **EVET'E YAKIN (`%48–65`, `K`)** — reklam payına ve boşaltma oranına bağlı |
| **4. Aktif Ağır İş Yükü (WebGL, Video/WebRTC, 5+ aktif korumalı SPA)** | `1.500–3.500 MiB` (`MODELED`) | `%5–15` (`E`) | `%8–20` (`E`) | `%8–20` (`E`) | `%5–18` (`E`) | **HAYIR** ($F+L > \%70$; hiçbir Chromium yolu geçemez) | **HAYIR** |
| **5. Ajan İş Yükü (%60–80 statik belge + %20–40 dinamik SPA)** | `301–725 MiB` / görev havuzu (`MEASURED`) | `%5–15` | `%10–20` | **`%50–75` (`E+F1`: HTTP/`html5ever` + geçici Chrome)** | **`%50–75`** (aynı HTTP hızlı yolu ile) | **EVET (`E`, durum kaybı yok)** — tarayıcı inşa etmeden | **EVET (`E`, ≥%66 statik payda)** |

**Önemli Epistemik Uyarı:** Yukarıdaki `3`, `4` ve `5` numaralı satırlar **analitik model (`MODELED`)** niteliğindedir. [resource-efficiency.md](resource-efficiency.md) kuralı gereği, eşlenmiş gerçek yaşam koşularında yeniden örneklenmiş `%95` güven aralığı alt sınırı ölçülmeden bu oranlar doğrulanmış ilan edilemez; **Bölüm 9'daki Codex doğrulama matrisi** tam olarak bu boşluğu kapatmak üzere bağlanmıştır.

---

## 5. Kaynaklar ve İç Belgeler Arasındaki Çelişkiler (`VERIFIED`)

Araştırma sırasında birincil kaynaklar, üretici pazarlama iddiaları ve proje içi belgeler arasında **9 somut çelişki** saptanmıştır:

1. **Google "Memory Saver %40 / 10 GB" İddiası vs Depo Ölçümü (`saver0` vs `saver2`):**
   - *Kaynak A:* Google resmi blogu (8 Ara 2022) Memory Saver ile *"up to 40% and 10GB less memory"* vadeder ([blog.google](https://blog.google/products/chrome/new-chrome-features-save-battery-and-make-browsing-smoother/)).
   - *Kaynak B:* Depomuzdaki [10-benchmark-results.md](10-benchmark-results.md) `MEASURED` ölçümünde 100 sekmede `saver0 = 2.391,63 MiB`, `saver2 = 2.387,34 MiB` (fark yalnızca **`%0,18`**!).
   - *Çözümleme:* Çelişkinin nedeni zaman ufkudur. Chromium `prefs.h` taban boşaltma eşiği Maximum modda bile ~2 saattir (veya OS bellek basıncı bekler). Depodaki `saver.py` birkaç saniyelik kısa aktif seri çalıştırdığı için Memory Saver hiç tetiklenmemiştir. Google'ın `%40` rakamı ise "up to" (tepe değer) olup uzun süre boşta kalmış sekmelerin atılmasına dayanır.
2. **Brave "%33–66 Daha Az RAM" İddiası vs Motor Eşitliği:**
   - *Kaynak A:* Brave'in kendi performans tanıtımları vanilla Chrome'a karşı `%33–66` daha az RAM bildirir.
   - *Kaynak B:* Bağımsız teknik analizler ve Chromium mimarisi, Brave ile Chrome'un aynı Blink/V8/Site Isolation çekirdeğini kullandığını, temiz/reklamsız sayfalarda bellek tüketiminin neredeyse özdeş olduğunu gösterir.
   - *Çözümleme:* Fark motor verimliliğinden değil, **varsayılan reklam/izleyici ön-engellemesinden** kaynaklanır. Chrome'a `uBOL` (Complete) veya `uBO` kurulduğunda farkın neredeyse tamamı kapanır.
3. **Kapatma/Boşaltma Tasarrufu (`%56,06`) vs "Sıfır Durum Kaybı" Şartı:**
   - *Kaynak A:* [10-benchmark-results.md](10-benchmark-results.md) `restore.jsonl` deneyi 20 sekmeden 19'unu kapatarak **`%56,06`** RAM düşüşü ölçtü.
   - *Kaynak B:* [01-product-requirements.md](01-product-requirements.md) ve [resource-efficiency.md](resource-efficiency.md) işlev eşitliği için *"kritik veri kaybı sıfır"* şartı koyar; ancak aynı `restore.jsonl` deneyinde **`95/95` geçici JS durumu kaybolmuştur**.
   - *Çözümleme:* `%50+` günlük RAM tasarrufu, mevcut Chromium mimarisinde **eşdeğer (`E`) değil, durum kayıplı (`K`)** bir optimizasyondur. Ürün bunu kullanıcıya açıkça etiketlemek ve form/edit/WebRTC/medya koruması koymak zorundadır.
4. **Oturum Bütçesi Örneği (`512 MiB`) vs Ölçülen 10 Sekme (`528,1 MiB`):**
   - *Kaynak A:* [resource-efficiency.md](resource-efficiency.md) örnek oturum sınırı $B_i = 512\text{ MiB}$, global limit $G = 2\text{ GiB}$ verir.
   - *Kaynak B:* [independent-review.md](independent-review.md) ve [summary.csv](../../benchmarks/summary.csv) yalnızca 10 sentetik `data:` URL sekmesinin bile **`528,10 MiB`** tükettiğini göstermiştir.
   - *Çözümleme:* $B_i = 512\text{ MiB}$, gerçek webde 2–4 sekmeyi bile taşıyamaz; bütçe kalibrasyonu gerçek web profilleriyle yeniden yapılmalıdır.
5. **Servo'nun "2026 İlerlemesi" vs Hedef Platform Sandbox Veto'su:**
   - *Kaynak A:* `servo.org` / Igalia 2026 raporları 1,7 milyon+ WPT alt testi, çok-süreçli mimari ve Windows AppContainer çalışmalarını vurgular ([wpt.servo.org](https://wpt.servo.org/)).
   - *Kaynak B:* [06-engine-capability-matrix.md](06-engine-capability-matrix.md) incelenen commit `7eee18270` (`components/servo/servo.rs#L1539-L1568`) içinde `create_sandbox` fonksiyonunun **Windows ve aarch64 için `panic` dalına girdiğini** doğrulamıştır.
   - *Çözümleme:* Pazarlama/ilerleme hızı, üretim güvenlik kapısını açmaz. Hedef platformda çalışan, doğrulanmış sandbox kanıtı gelene kadar Servo açık web için `NO-GO`'dur.
6. **MV3'ün Reklam Engellemeyi Kısıtlaması vs `uBOL`'nin Daha Düşük RAM Tüketmesi:**
   - *Kaynak A:* Gizlilik topluluğu MV3'ün `webRequestBlocking` kaldırarak reklam engelleyicileri zayıflattığını belgeler.
   - *Kaynak B:* Raymond Hill'in (`gorhill`) `uBlock Origin Lite` mimarisi, `declarativeNetRequest` sayesinde **sıfır sürekli arka plan süreci/service worker'ı** kullandığı için eklentinin kendi RAM/CPU ayak izinde MV2 `uBO`'dan daha hafiftir.
   - *Çözümleme:* MV3 *filtreleme derinliğinde ve dinamik kurallarda* gerileme yaratırken, *eklenti çalışma zamanı maliyetinde* kazanım sağlar; net sayfa RAM'i ise kaçırılan reklam/script miktarına bağlı olarak değişir (Codex testi `B-03`).
7. **CEF'in "Hafif Alloy Modu" Algısı vs CEF M128+ Gerçeği:**
   - *Kaynak A:* Eski bloglar ve topluluk yazıları CEF Alloy runtime'ının Chrome UI olmadan çok daha hafif olduğunu savunur.
   - *Kaynak B:* CEF M128+ **Alloy bootstrap'ini (`chrome_runtime = false`) tamamen kaldırmıştır**; artık yalnızca Chrome bootstrap üzerinde görsel `CEF_RUNTIME_STYLE_ALLOY` stili vardır (`VERIFIED`).
   - *Çözümleme:* CEF artık Chromium'un tam tarayıcı çekirdeğini başlatır; eski Alloy bellek varsayımları geçersizdir.
8. **05-architecture-options.md Puanı (`A=4,00` vs `F=3,30`) vs 2026 2-Haftalık Chrome Döngüsü & Codex F1/F2 Ayrımı:**
   - *Kaynak A:* [05-architecture-options.md](05-architecture-options.md) ilk matriste `A` (CEF)'yi 4,00, `F`'yi 3,30 puanlamıştır.
   - *Kaynak B:* [independent-review.md](independent-review.md) `F`'nin `F1` (ajan için yönetilen harici Chromium) ve `F2` (masaüstü Sistem WebView) olarak ayrılması gerektiğini ve `E`/`A` arasındaki farkın yalnızca **3,75 puanlık** ağırlık kaymasına duyarlı olduğunu göstermiştir. Üstelik **Chrome 153 (Eyl 2026) 2 haftalık sürüm döngüsü**, `A` (CEF) ve `C` (Chromium fork) seçeneklerinin maliyet/bakım puanını aşağı çeker.
9. **Memory Saver Sabit Zamanlayıcıları (`2s / 4s / 6s`) vs Proaktif Bellek Basıncı Sezgisi:**
   - *Kaynak A:* Birçok rehber ve kaynak sabiti `kDefaultMemorySaverModeTimeBeforeDiscardInMinutes = 120` (ve 4s/6s) olarak aktarır.
   - *Kaynak B:* Chromium `MemorySaverModeAggressiveness` proaktif sezgisel politikası, sistem bellek basıncı yükseldiğinde zamanlayıcı dolmadan da sekmeleri boşaltabilir; öte yandan form/ses/WebRTC/pinned koruma kuralları zaman dolsa bile boşaltmayı engeller.

---

## 6. Performans, Güvenlik ve Ürün Karar Matrisi (`INFERRED`)

Tek bir sayı iki farklı kullanım amacını (Günlük Masaüstü vs Ajan Platformu) gizlediği için, **05'teki ağırlık metodolojisi** genişletilerek iki ayrı bağlam puanlanmıştır (**1 = en zayıf / en yüksek maliyet**, **5 = en güçlü / en düşük maliyet**; `Perf` sütunu yerel geniş matris koşulmadığı için `HYPOTHESIS/MODELED` etiketlidir):

| # | Aday | Web Uyumu (%20) | Güvenlik & 2-Hafta Yama (%20) | RAM/Perf Potansiyeli? (%15) | Geliştirme & Bakım Maliyeti (%15) | Ürün Bağımsızlığı & AI/Ajan (%20) | Platform & Dağıtım (%10) | **Ağırlıklı Toplam /5** | Birincil Rol |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **1** | Chrome Varsayılan | 5 | 5 | 2 | 5 | 1 | 5 | **3,75** | Referans Taban |
| **2** | Güvenli Debloat Chrome + Max Saver + uBOL | 5 | 5 | 4 | 5 | 2 | 5 | **4,25** | **En İyi Günlük Sıfır-Bakım** |
| **3** | Ungoogled Chromium | 4 | 2 | 3 | 4 | 3 | 3 | **3,15** | Gizlilik (Güvenlik/DRM Zayıf) |
| **4** | Brave (Policy Debloat + `adblock-rust`) | 5 | 4 | 4 | 5 | 3 | 5 | **4,25** | **En İyi Günlük Reklam/MV2** |
| **5a** | Thorium | 4 | 1 | 3 | 3 | 2 | 3 | **2,60** | Veto (Yama Gecikmesi) |
| **5b** | Helium / Cromite / LibreWolf (Fork Grubu) | 4 | 3 | 4 | 3 | 3 | 3 | **3,35** | Niş Alternatif (Platform/Ekip Sınırı) |
| **6** | **Debloat Chrome + Harici Rust Governor & `E+F1` Ajan Daemon** | **5** | **5** | **4** | **4** | **4** | **4** | **4,40** | **ÖNERİLEN ÇEKİRDEK YOL** |
| **7** | Rust + GPUI + CEF | 4 | 3 | 3 | 2 | 5 | 3 | **3,45** | Faz 2 Koşullu (Ürün Farkı İçin) |
| **8** | Servo / Ladybird / Blitz | 2 | 1 | 4 | 1 | 5 | 2 | **2,55** | NO-GO (Sandbox & Uyum Engeli) |
| **9a** | Adaptif Çok Motor — **Ajan (HTTP + Ephemeral Chrome)** | 4 | 4 | 5 | 4 | 5 | 4 | **4,35** | **Aday 6'nın Ajan Çekirdeği** |
| **9b** | Adaptif Çok Motor — **Masaüstü (Servo/Blitz + CEF)** | 3 | 1 | 2 | 1 | 4 | 2 | **2,25** | Veto (Çift Motor RAM & Bakım Cezası) |

*Duyarlılık Notu:* Ağırlıklarda **Ürün Bağımsızlığı & AI** sütunu `%20`'den `%40`'a çıkarılıp **Geliştirme/Bakım Maliyeti** `%5`'e indirilirse (ör. 4+ kişilik fonlanmış tam zamanlı tarayıcı ekibi varsa) **Aday 7 (Rust + GPUI + CEF)** puanı `3,45`'ten **`3,95`** düzeyine yükselerek **Aday 6 (`4,40`)** ile rekabetçi hale gelir. Ancak mevcut ekip kapasitesinde ([13-roadmap-and-costs.md](13-roadmap-and-costs.md)) Aday 6 + 9a açık ara öndedir.

---

## 7. Stratejik Mimari Öneri: Ne Yapmalı, Ne Yapmamalı? (`INFERRED`)

```mermaid
flowchart TB
  subgraph Daily["Günlük Masaüstü (Yeniden İnşa YOK — Faz 1)"]
    P[OS Enterprise Policy Paketi<br/>Debloat + Max Memory Saver] --> CB[Chrome / Debloat Brave]
    CB <--> EXT[İnce MV3 Köprü Uzantısı<br/>chrome.tabs.discard]
    EXT <-->|Native Messaging stdio| GOV[Harici Rust Governor<br/>OS Bellek Basıncı + Akıllı Koruma]
  end

  subgraph Agent["Ajan & AI Platformu (E + F1 Çekirdek — Faz 1)"]
    CLI[CLI / MCP stdio / Anafor] --> BRK[Yerel Rust Policy Broker<br/>Egress/SSRF + Onay + Maskeli Audit]
    BRK --> Q[Belleğe Göre Kabul & Kuyruk]
    Q -->|Statik & Kimliksiz| HTTP[Rust HTTP + html5ever İşçisi<br/>~15-35 MiB, 0 Chrome Spawn]
    Q -->|JS / SPA / Etkileşim| CHR[Geçici Profilli Yönetilen Chromium<br/>Chrome for Testing, Ayrı --user-data-dir]
  end

  subgraph Phase2["Faz 2 Koşullu Kapı (Yalnız Ürün Gerektirirse)"]
    SHELL[Rust + GPUI + CEF SetAsChild<br/>vs F2 Sistem WebView]
  end

  BRK -.->|Görünür Ajan-İnsan Devri<br/>Kişisel Profil Paylaşımı YOK| CHR
  Agent -.->|Sadece 2-Haftalık SLA + Ürün Kanıtıyla| Phase2
```

### Somut Karar Kuralları
1. **Günlük Tarayıcıyı RAM İçin Yeniden İnşa Etme (`NO-REBUILD`):**
   - Debloat Chrome (`HighEfficiencyModeEnabled=true`, `MemorySaverModeSavings=2`, `GenAiDefaultSettings=2`, `BackgroundModeEnabled=false`, `NetworkPredictionOptions=2`, `MetricsReportingEnabled=false`) + `uBlock Origin Lite` (veya policy ile kripto/AI/VPN kapatılmış **Brave**), tek satır C++/CEF bakım yükü olmadan ve **0 gün güvenlik gecikmesiyle** Chromium tabanındaki pratik RAM tasarrufunun **%80+'ini** yakalar.
   - Eğer 2 saatlik Memory Saver eşiği çok yavaş kalıyorsa, tarayıcıyı fork'lamak yerine **Native Messaging + MV3 `chrome.tabs.discard` tabanlı harici Rust Governor** geliştir (`~40–80 saat`). Bu araç OS bellek basıncına ve yerel dönüş skoruna göre dakikalar içinde güvenli boşaltma yapabilir.
2. **Fork Seçeneklerini Ele:**
   - **Thorium:** 2025 duraklaması ve haftalar–aylar süren CVE gecikmesi nedeniyle üretim ve günlük güvenlik için **RET**.
   - **Ungoogled Chromium:** Otomatik güncelleyici, Safe Browsing ve Widevine eksikliği nedeniyle genel kullanıcıya önerilmez; yalnızca manuel sertleştirme bilen ileri kullanıcılar için niş seçenek.
   - **Cromite:** Resmi macOS derlemesi yok, tek geliştirici riski — iki hedefli (macOS arm64 + Win x64) ürün planımızla uyumsuz.
   - **Helium (`imputnet/helium`):** MV2 + uBO + ungoogled yaklaşımı ilginç ve izlenmeye değer, ancak 2 haftalık Chrome 153+ döngüsünde MV2 yamalarının sürdürülebilirliği kanıtlanana kadar ana taban yapılamaz.
3. **Asıl Mühendislik Yatırımını `Aday 6 + 9a` (`E + F1` Ajan Broker & Hızlı Yol) Üzerine Odakla:**
   - Ürünün gerçek farklılaşması (çevrimdışı yerel kontrol, SSRF/egress zorlaması, `UNKNOWN_EFFECT` sözleşmesi, güvenilir onay yüzeyi, statik belgelerde `%88–95` RAM kazancı ve MCP/CLI entegrasyonu) burada yatmaktadır.
   - Kişisel tarayıcı profili hiçbir koşulda ajan daemon'una açılmamalıdır (Chrome 136+ kilidiyle de uyumlu).
4. **Rust + GPUI + CEF (`Aday 7`) İçin Açık Koşullu Geçiş Kapısı:**
   - Yalnızca şu 4 koşulun **tümü** sağlanırsa Faz 2'ye geçir: (a) Ajan alpha (Faz 1) kullanıcı değerini kanıtlamış olmalı, (b) `B-01..B-06` Codex benchmark'larında harici governor + debloat yolunun çözemediği somut bir UX/güvenlik/devir engeli belgelenmeli, (c) macOS arm64 + Windows x64'te imzalı sandbox + IME + VoiceOver/NVDA kabul testleri (`P1/P2`) **`SetAsChild`** ile (OSR değil) geçilmeli, (d) yılda 6–26 Chromium/CEF yamasını ve kod imzalamayı karşılayacak sürekli ekip/CI bütçesi onaylanmalı.
5. **Servo, Ladybird ve Çift Render Motoru (`Aday 8 & 9b`) İzleme Takvimi:**
   - Servo (Win/aarch64 sandbox panic kalkana dek), Ladybird (Windows desteği + kararlı beta + sandbox denetimi gelene dek) ve çift masaüstü render motoru **kapalı** tutulur; 6 aylık aralıklarla yeniden gözden geçirilir.

---

## 8. Doğrulanmış Birincil Kaynaklar ve Resmi Bağlantılar (Erişim: 13 Aralık 2026)

### Chromium / Chrome Resmi Kaynak Kodu ve Politikalar
- Chrome Enterprise Policy Listesi: [chromeenterprise.google/policies/](https://chromeenterprise.google/policies/) (`HighEfficiencyModeEnabled`, `MemorySaverModeSavings`, `TabDiscardingExceptions`, `GenAiDefaultSettings`, `BackgroundModeEnabled`, `MetricsReportingEnabled`, `NetworkPredictionOptions`, `IntensiveWakeUpThrottlingEnabled`)
- Chromium Performance Manager Prefs & Aggressiveness: [components/performance_manager/public/user_tuning/prefs.h](https://chromium.googlesource.com/chromium/src/+/HEAD/components/performance_manager/public/user_tuning/prefs.h)
- Chromium Memory Saver Policy: [chrome/browser/performance_manager/policies/memory_saver_mode_policy.h](https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/performance_manager/policies/memory_saver_mode_policy.h)
- Chromium Freezing Policy: [components/performance_manager/freezing/freezing_policy.cc](https://chromium.googlesource.com/chromium/src/+/HEAD/components/performance_manager/freezing/freezing_policy.cc)
- Chromium Tab Lifecycle Unit (Discard/Freeze): [chrome/browser/resource_coordinator/tab_lifecycle_unit.cc](https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/resource_coordinator/tab_lifecycle_unit.cc)
- Chromium CDP `PageHandler::SetWebLifecycleState`: [content/browser/devtools/protocol/page_handler.cc](https://chromium.googlesource.com/chromium/src/+/HEAD/content/browser/devtools/protocol/page_handler.cc)
- Chrome 136+ Uzaktan Hata Ayıklama Değişikliği: [developer.chrome.com/blog/remote-debugging-port](https://developer.chrome.com/blog/remote-debugging-port)
- Page Lifecycle API: [developer.chrome.com/docs/web-platform/page-lifecycle-api](https://developer.chrome.com/docs/web-platform/page-lifecycle-api)
- Chrome Extensions `chrome.tabs` (`discard`): [developer.chrome.com/docs/extensions/reference/api/tabs](https://developer.chrome.com/docs/extensions/reference/api/tabs)
- Chrome Extensions Native Messaging: [developer.chrome.com/docs/extensions/develop/concepts/native-messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- Chromium Site Isolation & Sandbox Tasarımı: [new.chromium.org/developers/design-documents/site-isolation/](https://new.chromium.org/developers/design-documents/site-isolation/) · [www.chromium.org/developers/design-documents/sandbox/](https://www.chromium.org/developers/design-documents/sandbox/)
- Chrome Memory Saver Resmi Duyurusu (8 Ara 2022): [blog.google/products/chrome/new-chrome-features-save-battery-and-make-browsing-smoother/](https://blog.google/products/chrome/new-chrome-features-save-battery-and-make-browsing-smoother/)
- Chrome DevTools Protocol & MCP (Discarded Tab Timeout Kayıtları): [github.com/ChromeDevTools/devtools-protocol](https://github.com/ChromeDevTools/devtools-protocol) · [github.com/ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp)

### Debloat, Fork'lar ve Reklam Engelleme
- Just the Browser (Enterprise Policy Debloat): [github.com/corbindavenport/just-the-browser](https://github.com/corbindavenport/just-the-browser)
- Ungoogled Chromium: [github.com/ungoogled-software/ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium)
- Brave Browser, Group Policy & `adblock-rust`: [github.com/brave/brave-browser](https://github.com/brave/brave-browser) · [github.com/brave/adblock-rust](https://github.com/brave/adblock-rust) · [Brave Group Policy](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy) · [Brave Memory & Energy Saver](https://support.brave.app/hc/en-us/articles/13383683902733-How-do-I-use-the-Memory-and-Energy-Saver-features-in-Brave)
- Thorium: [github.com/Alex313031/thorium](https://github.com/Alex313031/thorium)
- Helium: [github.com/imputnet/helium](https://github.com/imputnet/helium)
- Cromite: [github.com/uazo/cromite](https://github.com/uazo/cromite)
- uBlock Origin & uBlock Origin Lite: [github.com/gorhill/uBlock](https://github.com/gorhill/uBlock) · [github.com/uBlockOrigin/uBOL-home](https://github.com/uBlockOrigin/uBOL-home)
- Gecko Karşılaştırma Referansları: [librewolf.net](https://librewolf.net/) · [github.com/zen-browser/desktop](https://github.com/zen-browser/desktop)

### Gömülü ve Alternatif Motorlar
- CEF (Kararlı `8900448` — `OnAcceleratedPaint`, `SetAsChild`, `RequestContext`): [github.com/chromiumembedded/cef](https://github.com/chromiumembedded/cef) · [cef_render_handler.h#L135-L175](https://github.com/chromiumembedded/cef/blob/8900448/include/cef_render_handler.h#L135-L175) · [tauri-apps/cef-rs](https://github.com/tauri-apps/cef-rs)
- GPUI: [github.com/zed-industries/gpui](https://github.com/zed-industries/gpui)
- Servo (WPT & `create_sandbox` commit `7eee18270`): [wpt.servo.org](https://wpt.servo.org/) · [servo.rs#L1539-L1568](https://github.com/servo/servo/blob/7eee18270e856711eb329793ea1b36dde95af35b/components/servo/servo.rs#L1539-L1568)
- Ladybird (23 Kas 2026 Public Alpha & Şub 2026 Rust Geçişi): [ladybird.org](https://ladybird.org/) · [github.com/LadybirdBrowser/ladybird](https://github.com/LadybirdBrowser/ladybird)
- Blitz: [github.com/DioxusLabs/blitz](https://github.com/DioxusLabs/blitz)

---

## 9. Codex Kritik Benchmark Kontrolü İçin Doğrulama Bağı ve Sonuç Eki

Bu bölüm, **Codex'in** [09-benchmark-methodology.md](09-benchmark-methodology.md) ve [resource-efficiency.md](resource-efficiency.md) sözleşmesi altında bağımsız olarak yürüteceği kritik benchmark ve çapraz kontrol aşaması için açık bağ (interface) bırakır. **Aşağıdaki `B-01` – `B-10` kalemleri ölçülene kadar bu belgedeki tüm `MODELED` / `HYPOTHESIS` oranları ön karar niteliğindedir.**

### 9.1 Codex Doğrulama Kalemleri (Claim-ID Sözleşmesi)

| ID | Sınanacak Kritik Sav (Bu Belgeden) | Gerekli Eşlenmiş Deney Tasarımı (`09` & `resource-efficiency` uyumlu) | Kabul / Çürütme Eşiği | Durum |
|---|---|---|---|---|
| **B-01** | Headed Chrome varsayılan vs Enterprise Debloat Chrome (`GenAI=2`, `Preload=2`, `Bg=false`, `Metrics=false`) net farkı `~%5–12` | Temiz profil, headed, 1/5/20/50 sekme, 15 dk aktif + 30 dk bekleme, 5+ bağımsız tekrar, `%95` bootstrap GA | Fark `<%5` ise debloat tek başına ihmal edilebilir; `>%15` ise taban kazancı beklenenden yüksek | `PENDING (Codex)` |
| **B-02** | Memory Saver Maximum (`MemorySaverModeSavings=2`) uzun bekleme (≥2 saat veya sentetik basınç) sonrası gerçekçi RAM düşüşü & durum kaybı oranı | 20 ve 50 karma sekme (makale + SPA + form + medya), 1 Hz integral footprint, restore p95 (ms) ve kaybedilen durum sayısı | `S ≥ %40` (eşik) veya `≥ %56`? Form/medya kaybı `0` mı? Restore `p95 ≤ 500 ms` mi? | `PENDING (Codex)` |
| **B-03** | Reklam/izleyici engelleme net RAM/CPU katkısı: Chrome + `uBOL` (Optimal & Complete) vs Brave (`adblock-rust` Standard & Aggressive) vs Brave + Policy Debloat | Aynı kaydedilmiş reklam-yoğun ağ replay'i (10–20 gerçekçi haber/SPA sayfası), filtre kapalı kontrol koluyla eşlenmiş | Brave vs Chrome+uBOL farkı `<%5` ise Brave'in avantajı yalnızca varsayılan yapılandırmadır | `PENDING (Codex)` |
| **B-04** | Harici Rust Governor (`MV3 chrome.tabs.discard` + Native Messaging + OS basıncı) ek maliyeti ($H$) ve dakikalar içi tasarrufu | 20/50 sekmede 15 dk çalışma, 5 dk boşta eşiği, korunan sekmeler muaf; `H` (extension + Rust daemon footprint) ayrı ölçülür | `H ≤ 25 MiB` ve `S_net ≥ %40` (sıfır korunan sekme kaybı) | `PENDING (Codex)` |
| **B-05** | `Page.setWebLifecycleState("frozen")` (durum koruyucu `E`) vs `chrome.tabs.discard` (durum kayıplı `K`) bellek ve CPU karşılaştırması | 20 aktif JS/SPA sekmesi, 10 dk arka plan; RAM (MiB) ve CPU (ms/dk) farkı | `freeze` RAM'de anlamlı düşüş (`>%10`) sağlıyor mu yoksa yalnız CPU mu düşürüyor? | `PENDING (Codex)` |
| **B-06** | `E + F1` Ajan Hızlı Yolu (Rust HTTP/`html5ever` + Ephemeral Chromium) vs Playwright/CDP tek havuz | %0, %40, %60, %80 statik görev karışımlı manifest; görev başına toplam RAM integral, CPU, fallback gecikmesi ve altın alan doğruluğu | `%60+` statikte `≥%50` RAM düşüşü, sıfır eksik/yanlış başarı | `PENDING (Codex)` |
| **B-07** | "Rust Marjı" doğrulaması: Minimal GPUI + CEF (`SetAsChild`) vs Headed Debloat Chrome (1 / 5 / 20 / 50 sekme) | Aynı Chromium sürümü (158.0.8127.108 veya güncel eş sürüm), macOS arm64 + Windows x64, Browser+GPUI süreçleri ayrı | Net fark tahmin edilen `−60` ile `+30 MiB` aralığında mı? | `PENDING (Codex)` |
| **B-08** | CEF OSR (`OnAcceleratedPaint` senkron kopya) vs `SetAsChild` grafik IPC maliyeti | 2x Retina 1280×800 ve 4K pencerede 60 Hz kaydırma + video; GPU/unified RAM farkı (MiB), kare süresi p95/p99 (ms), enerji (J) | OSR ek belleği tahmin edilen `+31–127 MiB` ve kare gecikmesi `+0,6–3 ms` aralığında mı? | `PENDING (Codex)` |
| **B-09** | Fork kıyaslaması: Ungoogled Chromium, Helium, LibreWolf, Zen Browser (ve varsa Thorium/Cromite) — bellek + CVE sürüm tarihi denetimi | Aynı sürüm penceresi ve aynı ağ replay'i; her ikili için upstream Chromium/Firefox sürüm sapması (gün cinsinden) kaydedilir | Yama gecikmesi `>7 gün` olan aday güvenlik kapısından düşer | `PENDING (Codex)` |
| **B-10** | Mevcut [10-benchmark-results.md](10-benchmark-results.md) süreç ayrıştırmasının bağımsız yeniden doğrulaması (`benchmarks/raw/*.jsonl`) | Kök PID (`Browser`) ve `max_child` (`GPU`) çıkarımının 270 kayıtta ve `restore.jsonl`'de PID kimliği / `ps` sınıflamasıyla çapraz kontrolü | Bölüm 3.1'deki `57,27 / 87,83 / 196,91 MiB` değerleri `±0,1 MiB` içinde doğrulanır | `PENDING (Codex)` |

### 9.2 Codex Sonuç Eki Bağlantı Alanı

Codex bağımsız benchmark ve doğrulama sonuçlarını aşağıdaki ek dosyaya yazabilir veya doğrudan aşağıdaki bloğa bağlayabilir:

- **Beklenen Ek Dosya Bağlantısı:** `[debloat-vs-rebuild-codex-appendix.md](debloat-vs-rebuild-codex-appendix.md)` *(henüz oluşturulmadı — Codex tarafından doldurulacaktır)*
- **Karar Güncelleme Kuralı:** Codex sonuç eki eklendikten sonra, `%95` bootstrap güven aralığı alt sınırı `%40` (veya `%56`) eşiğini doğrulayan veya çürüten her `B-01..B-10` sonucu Bölüm 0, 4 ve 6'daki `MODELED` etiketlerini `MEASURED` veya `REFUTED` olarak güncelleyecektir.

<!-- CODEX_BENCHMARK_APPENDIX_START -->
> **[CODEX EK ALANI — BOŞ]**  
> - Doğrulama Tarihi: `TBD`  
> - İncelenen Tarayıcı Sürümleri & SHA/İmza: `TBD`  
> - `B-01..B-10` Özet Tablosu & Ham Veri Yolu: `TBD`  
> - Gemini Bulgularına Onay / İtiraz / Revizyon Kararı: `TBD`
<!-- CODEX_BENCHMARK_APPENDIX_END -->
