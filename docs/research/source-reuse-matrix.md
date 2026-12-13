# Faz 0.3 · Yeniden Kullanım Matrisi (Reuse-First Engineering Policy)

13 Aralık 2026 · Her ürün gereksinimi şu öncelik sırasıyla değerlendirilmiştir: **(1) Doğrudan upstream kütüphane → (2) Mevcut açık kaynak uyarlama → (3) Dar vendor/patch → (4) Köken korumalı kod yeniden kullanımı → (5) Proje temeli/fork → (6) Yalnızca gerekçeli sıfırdan geliştirme.**

İlgili belgeler: [Açık Kaynak Hasadı](open-source-harvest.md) · [Orbit vs Stanene](orbit-stanene-comparison.md) · [Lisans Mimarisi](license-architecture.md) · [Eklenti Güvenliği](extension-compatibility-security.md) · [Foundation Kararı](foundation-decision.md).

---

## 1. Gereksinim Bazlı Yeniden Kullanım Kararları

| Ürün Gereksinimi | Seçilen Yol (1–6) | Upstream Aday / Kaynak | Lisans | Yeniden Yazma / Uyarlama Gerekçesi |
|---|---|---|---|---|
| **Chromium Web Motoru (Tier 2)** | **1 · Doğrudan upstream** | `cef 158.1.1+158.0.7` (`tauri-apps/cef-rs`) + stok Spotify CEF | `MIT OR Apache-2.0` / `BSD-3-Clause` | Özel Chromium/CEF derlemesi 3 saat / 140–200 GB disk ve her sürümde C++ yama bakım maliyeti getirir ([Upstream Bakım](upstream-maintenance-strategy.md)). |
| **Masaüstü UI Çerçevesi** | **3 · Dar vendor/patch** | `zed-industries/gpui` (`0.3.0` / `ef075910`) + temiz `ztracing` stub & BGRA yüzey yaması | `Apache-2.0` (`ztracing` GPL çıkarılarak) | Stok GPUI `paint_surface` yalnızca YCbCr 4:2:0 destekler; küçük BGRA + borderless panel yaması tüm UI'yı yeniden yazmaktan katbekat ucuzdur. |
| **GPUI ↔ CEF Gömme Köprüsü** | **2 · Uyarlama** | [`bokuweb/gpui-cef@6b6a1d0`](https://github.com/bokuweb/gpui-cef/tree/6b6a1d0) (OSR/IME/pump) + Faz 0.2 tek-host PoC + Chrome Style prototipi | `MIT OR Apache-2.0` | `bokuweb/gpui-cef` izinli lisanslıdır ve IME/pump sorunlarını çözmüştür; `cef 151 → 158` yükseltmesi + Chrome Style pencere yolu eklenerek GPL-3.0 bulaşması önlenir. |
| **Hafif Doküman Motoru (Tier 1)** | **1 · Doğrudan upstream (koşullu)** | `blitz-{dom,html,paint,traits} =0.3.0-beta.7` + `anyrender_vello_cpu 0.20.0` | `MIT OR Apache-2.0` + Stylo `MPL-2.0` | Faz 0.2'de 20 zengin belgede `103,7 MiB` (`−87,1%` işçi) doğrulandı; yalnızca belge başı OS sandbox (`B4`) sonrası ağ içeriğine açılır. |
| **Reklam / İzleyici Engelleme** | **1 · Doğrudan upstream** | `adblock 0.13.7` (`brave/adblock-rust`) + MV3 DNR kuralları | `MPL-2.0` | Endüstri standardı Rust EasyList/uBO motoru; sıfırdan filtre ayrıştırıcı yazmak gereksizdir. |
| **Tier 0 HTML → Semantik Parser** | **1 + 6 · Upstream + İnce Sarmalayıcı** | `lol_html 3.0.3` / `scraper 0.29.0` + özgün `rb-parser-worker` | `BSD-3-Clause` / `ISC` / `MIT OR Apache-2.0` | Ajan token optimizasyonu, bütçe kotaları ve OS sandbox'lı işçi sınırları bize özgü çekirdek değerdir. |
| **Ajan Anlık Görüntü Formatı** | **4 · Köken korumalı uyarlama** | [`vercel-labs/agent-browser`](https://github.com/vercel-labs/agent-browser) (`cli/src/native/{snapshot,element}.rs` deseni) | `Apache-2.0` | Kompakt erişilebilirlik ağacı ve `@eN` referans eşlemesi doğrulanmış açık kaynak desenidir (`NOTICE` korunur). |
| **Bağımsız Agent Daemon, MCP, CLI & Resource Governor (Stage C)** | **6 · Özgün geliştirme** | Özgün `rb-core`, `rb-governor`, `rb-cdp`, `rb-mcp-server`, `rb-cli`, `rb-agent-daemon` | `MIT OR Apache-2.0` | Orbit/Stanene yalnızca çalışan GUI'yi sürer; bağımsız headless daemon, B1 güvenlik kapısı, durum-denetimli tahliye ve bellek baskısı yöneticisi mevcut projelerde yoktur. |
| **Eklenti Çalışma Zamanı** | **1/2 · CEF Chrome Style Prototipi** | CEF 158 `cef_browser_view_create` + `NORMAL` toolbar | `BSD-3-Clause` | Orbit/Stanene Alloy shim köprüsü `activeTab+scripting → <all_urls>` ve zorunlu `nativeMessaging` yetki genişlemesi yaptığı için **doğrudan yeniden kullanım reddedildi** ([Eklenti Güvenliği](extension-compatibility-security.md)). |
| **macOS Paketleme, İmzalama, Sparkle & Smoke Test Kalıpları** | **2/4 · Desen ve Araç Uyarlama** | Sparkle 2.x (`MIT`) + Stanene `pins.json`/`deny.toml`/`cef_bump`/`bench_budget` kalıpları | `MIT` / Temiz yeniden yazım *(veya GPL-3.0 masaüstü dalı)* | Sparkle doğrudan kullanılır. Stanene'nin CI/pin/bütçe kalıpları GPL kodu kopyalamadan temiz Python/Rust olarak veya ayrı GPL-3.0 masaüstü deposunda uygulanır. |
| **DRM / FairPlay (macOS) & Keychain İzolasyonu** | **4 · Mimari Desen Yeniden Kullanımı** | Orbit `engines.rs` (`WKWebView` FairPlay yönlendirmesi) ve `keychain.rs` (özel Keychain öğesi) desenleri | Temiz uygulama *(veya GPL-3.0 masaüstü dalı)* | Google Widevine lisansı olmadan yasal macOS DRM çözümü ve paylaşımlı `"Chromium Safe Storage"` çakışmasının çözümü kanıtlanmıştır. |

---

## 2. Masaüstü Tarayıcısı İçin 5 Foundation Alternatifinin Karşılaştırması

| Kriter (Öncelik Sırasıyla) | A · Orbit (`5e0e2dd`) Tabanlı Fork | B · Stanene (`a57ba17`) Tabanlı Fork | C · `bokuweb/gpui-cef` (`6b6a1d0`) Minimal Temel | D · Faz 0.2 PoC'sini Genişletme | E · **Hibrit Çift-Sınır: İzinli Çekirdek (Stage C) + `bokuweb/gpui-cef` & Chrome Style (Stage D)** |
|---|---|---|---|---|---|
| **1. Güvenlik & Eklenti Eşdeğerliği** | **Zayıf** (Alloy `activeTab` genişlemesi, imzasız `installed.json`, eksik publisher proof) | **Orta** (PR #9/#16 sertleştirmeli, ama temel Alloy genişlemesi sürüyor) | **Yüksek** (eklenti shim'i yok; sıfırdan temiz Chrome Style yolu açılabilir) | **Yüksek** (temiz güvenlik sınırları, ama her şeyi baştan kurmak gerekir) | **En Yüksek** (B1 izinli çekirdek + üçüncü taraf eklentiler Chrome Style kanıtlanana kadar kapalı) |
| **2. Lisans Esnekliği** | `GPL-3.0-only` (tüm uygulama) | `GPL-3.0-only` (tüm uygulama) | `MIT OR Apache-2.0` | `MIT OR Apache-2.0` | **Çekirdek/Daemon `MIT OR Apache-2.0`**; masaüstü kabuğu `MIT OR Apache-2.0` *(isteğe bağlı GPL-3.0 Orbit hızlandırma opsiyonu ayrı süreç sınırında)* |
| **3. Chrome Parity Hızı (macOS)** | Çok Hızlı (75K satır hazır kabuk) | Hızlı (Orbit'ten ~15–20 commit geride + üstün CI) | Orta (OSR/IME/pump hazır; UI kabuğu sıfırdan) | Yavaş (IME, OSR, paketleme sıfırdan) | **Dengeli** (Stage C haftalar içinde değer üretir; Stage D `bokuweb/gpui-cef` + Chrome Style ile temiz ilerler) |
| **4. Çapraz Platform (Win/Linux)** | Yok (macOS-only) | Yok (macOS-only) | `wry` taslağı var; CEF Win eklenebilir | Tasarım aşamasında | **En İyi** (Stage C çekirdek 1. günden çapraz platform Rust!) |
| **5. Kaynak Verimliliği & Adaptif Mimari** | Zayıf (`1,49 GB` / 10 site; `MOST_AWAKE=10`; Blitz/adblock yok) | Zayıf (Orbit ile aynı motor, CI bütçe kapısı var) | Tam kontrol (Governor + Blitz + `adblock-rust` doğrudan eklenir) | Tam kontrol | **En Yüksek** (Resource Governor + `adblock-rust` + Blitz Tier 1 + CEF Hot-Pool çekirdekten yerleşik) |
| **6. Upstream Bakım Maliyeti** | Yüksek (75K satır fork + 3 yönlü merge + Alloy yamaları) | Yüksek (Orbit + Stanene + CEF + Zed 4 yönlü senkron) | Düşük-Orta (`cef 158` + GPUI) | Orta | **Düşük-Orta** (küçük, modüler crate'ler; sıfır özel CEF C++ yaması) |
