# Faz 0.3 · Mimari Uzlaştırma ve Foundation Kararı

13 Aralık 2026 · Bu belge Faz 0.2 kanıtlarını, Faz 0.3 açık kaynak hasadını ve [Codex Eklenti Güvenliği Denetimini](extension-compatibility-security.md) birleştirerek Stage B → Stage C → Stage D uygulama temelini kilitler.

İlgili ADR'ler: [ADR-0006 Foundation ve Lisans Sınırı](../adr/0006-foundation-and-license-boundary.md) · [ADR-0007 Eklenti Çalışma Zamanı Güvenlik Politikası](../adr/0007-extension-runtime-security-policy.md).

---

## 1. Nihai Foundation Kararı (Öncelik Sırasına Göre)

### Karar 1 — Stage C (Hemen Başlatılan Kapsam): Temiz, İzinli Rust Çekirdek ve Agent Platformu (`GO`)
- **Çalışma alanı:** `crates/rb-core`, `crates/rb-governor`, `crates/rb-parser-worker`, `crates/rb-cdp`, `crates/rb-mcp-server`, `crates/rb-cli`, `crates/rb-agent-daemon`.
- **Lisans:** `MIT OR Apache-2.0` (sıfır GPL/AGPL bağımlılığı; `cargo deny` ile doğrulanacak).
- **Neden yeniden kullanım yerine özgün çekirdek?** Orbit'in `crates/orbit-agent` bileşeni `GPL-3.0-only` altındadır ve yalnızca açık GUI penceresini sürer; bağımsız headless Agent Daemon, B1 güvenlik kapıları (yetkili IPC, profil ayrımı, OS-sandbox'lı ayrıştırıcı işçisi, SSRF/DNS rebinding/yönlendirme savunması), durum-denetimli Resource Governor ve bellek baskısı yöneticisi hiçbir upstream projede yoktur.
- **Korunan Faz 0.2 yatırımı:** Faz 0.1/0.2'de doğrulanan `rb-core..rb-agent-daemon` modül sınırları, B1 güvenlik gereksinimleri, CDP/DNR mekanizması ve kalıcı `.cache/` (Rust `1.100.1`, Cargo önbelleği) doğrudan kullanılır.

### Karar 2 — Stage D (Masaüstü Tarayıcı Temeli): `bokuweb/gpui-cef` (`MIT OR Apache-2.0`) + CEF 158 Chrome Style Prototipi (`CONDITIONAL GO`)
- **Birincil masaüstü yolu:**
  1. [`bokuweb/gpui-cef@6b6a1d0`](https://github.com/bokuweb/gpui-cef/tree/6b6a1d0) (`MIT OR Apache-2.0`) izinli temelini `cef = "158.1.1+158.0.7"` ve vendored Zed GPUI (`Apache-2.0`, `ztracing` no-op stub + BGRA IOSurface yaması) ile yükseltmek.
  2. Üçüncü taraf MV3 eklenti uyumluluğu için **önce CEF 158 Chrome Style (`cef_browser_view_create` + `NORMAL` toolbar)** prototipini doğrulamak ([ADR-0007](../adr/0007-extension-runtime-security-policy.md)). Chrome ile izin eşdeğerliği (`aday yetkileri ⊆ Chrome yetkileri`) kanıtlanana kadar üçüncü taraf eklentiler **KAPALI** tutulur.
  3. Orbit/Stanene'nin **mimari desenlerini** (kod kopyalamadan) uyarlamak: özel macOS Keychain öğesi, macOS `WKWebView` FairPlay DRM yönlendirmesi, `AXRole` erişilebilirlik tetikleyicisi, Sparkle imzalı güncelleme, 49 adımlı smoke test ve `bench_budget` CI kapısı.
- **Neden doğrudan Orbit/Stanene fork'u seçilmedi?**
  1. **Öncelik #1 (Güvenlik):** Orbit/Stanene'nin Alloy+JS eklenti köprüsü `activeTab+scripting → <all_urls>`, zorunlu `nativeMessaging`, eksik CRX3 yayıncı kanıtı, global `--load-extension` ve güncelleme host-farkı atlama hatalarıyla temel güvenlik ilkemizi ihlal etmektedir ([extension-compatibility-security.md](extension-compatibility-security.md)). Bu köprü zaten kapatılmak/yeniden mimarilendirilmek zorundadır.
  2. **Öncelik #5 & #6 (Verimlilik & AI-Native):** Orbit 10 sitede `1.494 MB` (Chrome `1.663 MB`'ye göre yalnızca `%10` düşük) tüketir; Blitz Tier 1, `adblock-rust`, agresif Resource Governor ve bağımsız Agent Daemon barındırmaz.
  3. **Lisans & Çapraz Platform:** Orbit/Stanene `GPL-3.0-only` ve macOS-only'dir. `bokuweb/gpui-cef` ise `MIT OR Apache-2.0` altında olup temiz çapraz platform (macOS + Windows CEF) yolunu açık tutar.
- **Açık geri dönüş opsiyonu (Eğer Stage D'de hız önceliklenirse):** Kullanıcı açıkça `GPL-3.0-only` masaüstü dağıtımını onaylarsa Orbit `5e0e2dd` + Stanene PR `#9/#16/#17/#21` tabanı ayrı bir GPL-3.0 masaüstü paketinde kullanılabilir — ancak o durumda bile Alloy eklenti köprüsü kapatılıp Chrome Style'a geçilmedikçe üçüncü taraf eklentiler açılmaz ve `rb-agent-daemon` yalnızca süreç-dışı IPC ile bağlanır.

### Karar 3 — Motor, Güvenlik ve Kapsam Sabitleri (Değişmez)
- **Uyumluluk Modu:** Varsayılan **Chromium (CEF 158+)** — eklentiler, oturumlar, formlar, ödeme, medya, JS uygulamaları ve belirsiz sayfalar daima Chromium'da açılır.
- **Adaptif Mod (Stage E):** Yalnızca **B4** (belge başına OS sandbox, paketli font, SVGZ/DTD reddi, sert kotalar, GPUI IPC, erişilebilirlik) geçtikten sonra salt okunur statik belgeler için Blitz Tier 1 (`vello_cpu`) etkinleştirilir; kullanıcıya açık motor göstergesi, site bazlı tercih ve tek tık Chromium geçişi sunulur.
- **K2:** **KAPALI (NO-GO)** — B2 çözülmeden açılmaz.
- **E3 (`--process-per-site`):** **VARSAYILAN DIŞI DENEY** — B3 çözülmeden açılmaz.
- **Servo / Çift Tam Web Motoru / Özel Chromium Fork:** **NO-GO** olarak kapalı kalır.
- **Windows x64, Patentli H.264/AAC, Widevine, İmzalı Yayın:** İlgili ortam/lisans/kimlik bilgisi kapıları kapanana kadar `BLOCKED` olarak tutulur; bağımsız macOS ve çekirdek Rust geliştirmesini durdurmaz.

---

## 2. Stage B → Stage C Giriş Kapısı Kontrolü (`PASS`)

| Giriş Koşulu | Durum | Kanıt |
|---|---|---|
| Kaynak kökeni & Orbit vs Stanene ayrıştırması | **PASS** | [open-source-harvest.md](open-source-harvest.md), [orbit-stanene-comparison.md](orbit-stanene-comparison.md), [SOURCE_PROVENANCE.md](../../SOURCE_PROVENANCE.md) |
| Lisans sınırları ve GPL/MPL/patent uyumu | **PASS** | [license-architecture.md](license-architecture.md), [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) |
| Eklenti güvenlik analizi (19 vektör, Codex) | **PASS** | [extension-compatibility-security.md](extension-compatibility-security.md) |
| Chrome Replacement Index (CRI > 90) & Parity | **PASS** | [chrome-parity-requirements.md](chrome-parity-requirements.md) |
| Upstream Chromium/CEF güvenlik güncelleme SLA | **PASS** | [upstream-maintenance-strategy.md](upstream-maintenance-strategy.md) |
| Stage C (`rb-core..rb-agent-daemon`) kapsam ve B1 hedefleri | **PASS** | [ADR-0006](../adr/0006-foundation-and-license-boundary.md) — **Stage C otomatik başlatılabilir.** |
