# Phase 0.1 — GPUI + CEF Prototipi, Servo / Rust Motorları ve Tek vs Çift Motor Maliyeti

13 Aralık 2026 · Phase 0.1 (WP4–WP5) · **MEASURED / VERIFIED** (Codex bağımsız inceleme düzeltmeleri işlendi). Platform: Apple M6, macOS 27.2.1 (arm64, 32 GiB RAM), Rust `1.100.1`, GPUI `0.3.0`, CEF `158.0.7+g8900448+chromium-158.0.8127.108`, Google Chrome `158.0.8127.108`, Servo `v0.9.0-d3c09dcb1`. [Bağımsız inceleme](phase01-independent-review.md) · [Yeniden üretim protokolü](../../benchmarks/phase01/README.md) · [Renderer profil raporu](phase01-renderer-and-lifecycle.md).

## 1. GPUI 0.3.0 Yerel Kabuk Prototipi ve Marjinal Arayüz Maliyeti (WP4a)

[PoC kodu](../../poc/gpui-cef/src/main.rs) · [Ham ölçüm (n=5)](../../benchmarks/phase01/gpui_shell_results.json).

- **Derleme Bulgusu (VERIFIED):** Tam Xcode kurulu olmayan (yalnızca Apple CommandLineTools bulunan) macOS arm64 ortamında `gpui_platform 0.3.0` **`runtime_shaders`** özelliği ile `xcrun metal` gerektirmeden (çalışma zamanı `MTLCompilerService` üzerinden) temiz biçimde derlendi (577 crate, ilk release derleme 35 sn, artımlı derleme 0,52 sn).
- **MEASURED (n=5 tekrar, 1280×800 Metal pencere, statik 20 sekme şeridi + adres çubuğu + durum çubuğu yer tutucusu):**
  - Medyan fiziksel ayak izi (`proc_pid_rusage` = `footprint`): **30,88 MiB** (aralık `30,80–31,00 MiB`).
  - Çekirdek VM dağılımı: `Malloc Small` 12,9 MiB, `IOSurface` 3,97 MiB, `IOAccelerator (graphics)` 3,94 MiB, `__DATA_DIRTY` 1,55 MiB, `__DATA` 1,46 MiB, `Owned graphics` 1,12 MiB.
  - Açılış gecikmesi: tüm 5 koşu medyanı **45,11 ms**, ilk soğuk shader derlemesi (`353,36 ms`) hariç 4 sıcak koşu medyanı **44,22 ms**.
  - Release ikili boyutu: **10,56 MiB** (`11.077.296` bayt).
- **Marjinal Kazanç Sınırı (`INFERRED`):** Bu PoC yalnızca GPUI kabuğudur; viewport alanı ve `Sandbox: ON` etiketi sabit yer tutucu metindir. Gerçek GPUI + CEF tek süreç bütünleşmesi Phase 0.2 kapısıdır. GPUI tek başına `30,88 MiB` (`R`) tükettiğinden, arayüzü Rust'a taşımak tek başına %50 RAM hedefini karşılamaz.

---

## 2. Sandbox Etkin CEF 158.0.7 Alloy Prototipi (WP4b — P1/P2)

[CEF host kodu](../../poc/gpui-cef/cef_host/main.mm) · [Helper kodu](../../poc/gpui-cef/cef_host/helper.mm) · [Derleme ve ölçüm](../../poc/gpui-cef/cef_host/build_and_bench.py) · [Ham veri (n=3)](../../benchmarks/phase01/cef158_alloy_results.json).

### 2.1 macOS Sandbox Kurulumu ve Kanıt Sınırı (P1)
- `CefBench.app` paketi 5 macOS Helper paketi (`Helper`, `GPU`, `Renderer`, `Plugin`, `Alerts`) ve `settings.no_sandbox = 0` ile derlendi. [Helper kodu](../../poc/gpui-cef/cef_host/helper.mm) `CefScopedSandboxContext::Initialize(argc, argv)` başarısız olursa `exit(101)` ile kapanır.
- Çalıştırma sırasında framework paket dışına sembolik bağlandığında macOS Seatbelt'in `dlopen` çağrısını reddettiği gözlemlenmiş, framework APFS clone (`cp -cR`) ile paket içine alındığında tüm süreçlerde `--no-sandbox` bayrağı olmadan (`no_sandbox_seen=False`) çalışmıştır.
- **İnceleme Şerhi (BLOCKER — Phase 0.2):** Sembolik bağ reddinin ham günlüğü arşivlenmemiş, JSON çıktısındaki `sandbox_enabled=True` sabit yazılmış ve süreç rolü bazında OS kısıtları ile TLS/Safe Browsing çalışma zamanı reddi test edilmemiştir. İmzalı macOS arm64 ve Windows x64 paketlerinde süreç bazlı negatif sandbox doğrulaması Phase 0.2 zorunlu kapısıdır.

### 2.2 CEF 158.0.7 Alloy Ölçümleri (n=3) ve Kritik Kapatma Bulgusu

|Sekme Sayısı (CEF 158.0.7 Alloy)|CEF Medyan (MiB)|Browser / GPU / Renderer / Util (MiB)|Kıyas Notu|
|---:|---:|---|---|
|1 sekme (`article`)|**246,41**|57,3 / 45,0 / 97,9 (3p) / 44,9|Phase 0 headless Chromium 159 1-sekme medyanı ~309 MiB (eşlenmiş headed Chrome 158 1-sekme tabanı henüz alınmadı)|
|5 sekme|511,25|62,8 / 157,9 / 244,4 (7p) / 46,1|GPU `157,9 MiB`|
|10 sekme|779,74|75,5 / 221,7 / 435,4 (12p) / 47,9|GPU `221,7 MiB`|
|**20 sekme (naif çoklu view)**|**1.300,22**|90,4 / **341,5** / **810,5** (22p) / 51,0|WP3 headed Chrome 158 20-sekme medyanı `817,45 MiB` (CDP + ek boş hedef dahil); CEF naif yerleşim **+%59,1 daha yüksek**|
|**20 sekme → 19 kapatma sonrası (+3,5 sn)**|**1.302,86**|GPU **347,75** / Renderer **22 → 22 süreç**|**BELLEK İADESİ GERÇEKLEŞMEDİ!**|

> [!CAUTION]
> **MAJOR Bulgu — CEF Bellek İadesi Henüz Kanıtlanmadı:** [Ham kayıtta](../../benchmarks/phase01/cef158_alloy_results.json) `close_browser(1)` çağrısından 3,5 saniye sonra bile toplam medyan `1.300,22 → 1.302,86 MiB` ve renderer sayısı `22 → 22` kalmıştır. [Host kodu](../../poc/gpui-cef/cef_host/main.mm) `on_before_close` onayını beklemeden `CEF_EVICTED` yazmış ve 19 alt `CefBrowser` sürecinin gerçekten kapandığını doğrulamamıştır. Ayrıca `30,88 MiB (GPUI) + 246,41 MiB (CEF) = 277,29 MiB` değeri iki ayrı uygulamanın aritmetik toplamıdır (**MODELED**), bütünleşik tek-süreç ölçümü değildir.
>
> **Sonuç:** Tek süreçli GPUI + CEF entegrasyonu, `on_before_close` doğrulamalı gerçek `CefBrowser` kapanışı ve 1/3/5 canlı görünüm sıcak havuzunda kalıcı GPU/renderer bellek iadesi **Phase 0.2 zorunlu çıkış kapısıdır**.

---

## 3. Servo v0.9.0 ve Alternatif Rust Motorları (WP5a)

[Servo deney betiği](../../benchmarks/phase01/servo_bench.py) · [Ham sonuçlar (n=3)](../../benchmarks/phase01/servo_results.json).

### 3.1 Servo `v0.9.0-d3c09dcb1` (11 Aralık 2026, resmi `aarch64-apple-darwin.dmg`)
- **Güvenlik (Çalışma Zamanı Panik Doğrulaması):** Resmi macOS ARM64 ikilisi `-M -S` bayraklarıyla çalıştırıldığında anında panikledi:
  `Sandboxing is not supported on Windows, iOS, ARM, RISC-V targets and android. (thread main, at components/servo/servo.rs:1533)`
  macOS ARM64 için sandbox engeli çalışma zamanında doğrulandı (Windows engeli kaynak kodu ve panik mesajında yer alıyor; yerel Windows ikilisi çalıştırılmadı). Not: Yerel URL kullanımı tek başına dış ağ trafiğinin engellendiğini kanıtlamaz.
- **Uyumluluk (WebDriver, 5/5 sentetik arketip):** `minimal`, `article` (PNG görseller), `spa` (2.500 JS kaydı + open Shadow DOM), `editor` (`contentEditable`), `canvas` (WebGL + 107 rAF karesi) tamamında `rbReady=true` geçti.
- **Bellek Tüketimi (MEASURED, n=3):**

|Arketip|Servo v0.9.0 Headed (Tek Süreç, Sandbox YOK)|Servo v0.9.0 Headless (`-z`)|Servo v0.9.0 Multiprocess (`-M`, Sandbox YOK)|Kıyas: CEF 158 Alloy (1 Sekme)|
|---|---:|---:|---:|---:|
|`minimal`|325,19 MiB|123,42 MiB|—|—|
|`article`|**376,06 MiB**|150,34 MiB|**385,50 MiB** (2 süreç)|**246,41 MiB** (Servo **+%52,6 daha yüksek**)|
|`editor`|358,05 MiB|160,78 MiB|—|—|
|`spa`|**424,56 MiB**|195,74 MiB|**439,33 MiB** (2 süreç)|—|
|`canvas`|**451,03 MiB**|229,42 MiB|—|—|

### 3.2 Diğer Rust Motorları (VERIFIED Upstream Meta)
- **Blitz (`DioxusLabs/blitz`, Apache-2.0, HEAD `6952488426f0`, 11.12.2026):** `stylo` + `taffy` + `anyrender/vello` tabanlı belge odaklı HTML/CSS motoru. Tam JS ve web güvenlik modeli barındırmaz; yalnızca salt okunur belge görünümü için ileride değerlendirilebilir.
- **Verso (`versotile-org/verso`, Apache-2.0, HEAD `eb719bdd6c7b`, 08.10.2025):** 14 aydan uzun süredir durgun; Servo üzerine kurulu olduğundan aynı sandbox engelini ve bellek tabanını taşır (**NO-GO**).

---

## 4. Tek Motor vs Çift Motor Eşzamanlı Maliyet Ölçümü (WP5b)

[Eşzamanlı deney betiği](../../benchmarks/phase01/dual_engine_bench.py) · [Ham sonuçlar (n=3)](../../benchmarks/phase01/dual_engine_results.json). İş yükü: 20 karma sekme (12 statik makale + 8 dinamik SPA/editör/canvas).

|Senaryo (n=3 medyan)|Sınıf|Ölçülen Toplam RAM (MiB)|Chrome 20'ye Göre Fark|Eşdeğerlik ve Kapsam Şerhi|
|---|---|---:|---:|---|
|Tek Motor: Headed Chrome 158 (20 karma sekme)|Referans|**865,20**|—|Taban|
|Çift Motor A: Servo v0.9.0 (1 statik) + Chrome 158 (8 dinamik)|K / Veto|**939,23** (rep 2: `376,39 + 562,95`)|**−%8,56 (daha yüksek)**|Yalnız `1+8` noktası ölçüldü; tek noktadan tüm `n` için başa baş dışlanamaz, ancak ARM64/Windows sandbox vetosu kesindir|
|Çift Motor B: GPUI Minimal Okuyucu PoC (12 statik) + Chrome 158 (8 dinamik)|**K-Okuyucu (Dar PoC)**|**609,85** (`31,92 + 577,93`)|**+%29,51**|PoC yalnızca metin blokları (ilk 24 blok); görsel, tablo, kaydırma, sekme geçişi ve `html5ever` yok|
|Statik-Yalnız: GPUI Minimal Okuyucu PoC (12) vs Chrome (12 makale)|**K-Okuyucu (Dar PoC)**|**31,92** vs **607,84**|**+%94,75**|Eşdeğer tam web sayfası değil; yalnızca sade metin/ajan okuma modu potansiyelini gösterir|

> [!NOTE]
> **Okuyucu PoC Şerhi:** [static_reader.rs](../../poc/gpui-cef/src/bin/static_reader.rs) kasıtlı olarak çok hafif bir metin-bloğu PoC'sidir (etiket metin aramasıyla ilk 24 blok, görsel/tablo/kaydırma/sekme geçişi olmadan). Bu nedenle bu ölçümden tam makale eşdeğerliği, `html5ever` maliyeti veya `2 sekmede başa baş` iddiası çıkarılmaz; gerçek `html5ever` + görsel/tablo destekli okuyucu ölçümü Phase 0.2'de yapılacaktır.
