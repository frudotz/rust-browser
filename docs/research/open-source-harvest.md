# Faz 0.3 · Açık Kaynak Hasadı ve Ekosistem Envanteri

13 Aralık 2026 · **Baseline:** `research/phase-0` (`5af129b`).
Bu belge, üretim geliştirme öncesinde incelenen birincil kaynak depoların (`emilnator/orbit`, `comonadhq/stanene`, `bokuweb/gpui-cef`) ve görev bazlı ekosistem bileşenlerinin **kaynak kodu, git geçmişi, lisans ve teknik yetenek** envanterini kaydeder. Hiçbir haricî kurulum betiği körlemesine çalıştırılmamıştır; tüm depolar `.cache/upstream/` altında salt okunur incelenmiştir.

İlgili belgeler: [Orbit vs Stanene Karşılaştırması](orbit-stanene-comparison.md) · [Eklenti Uyumluluğu ve Güvenliği](extension-compatibility-security.md) · [Chrome Parity ve CRI](chrome-parity-requirements.md) · [Upstream Bakım Stratejisi](upstream-maintenance-strategy.md).

---

## 1. Birincil Kaynak Depolar (Tam Kaynak Kodu İncelemesi)

| Depo ve Sabit Commit | Sürüm / Aktivite | Lisans (SPDX) | Platform / Motor | Boyut (yakl.) | Gerçek Teknik Yetenekler ve Sınırlar |
|---|---|---|---|---|---|
| **[emilnator/orbit](https://github.com/emilnator/orbit/tree/5e0e2dd)** · `5e0e2dd` | `v0.1.10` · 35 commit · 178 ★ · 19 fork · 11 issue/PR (6 açık) | **`GPL-3.0-only`** (`LICENSE` 35.149 B) | macOS arm64 (`cef = "158"`, vendored Zed GPUI `ef075910`) | 440 dosya · ~75K satır Rust/JS | Tam GPUI+CEF 158 masaüstü tarayıcı (`app/src/browser/` 29,6K satır): Spaces, profiller, OSR zero-copy BGRA IOSurface + Native `NSView`, WKWebView FairPlay DRM yönlendirmesi, Chrome/Arc/Safari/Firefox içe aktarıcı, Keychain izolasyonu, `xtask` imzalama/notarization/Sparkle, 49 adımlı `smoke_test.py`, `orbit-agent` MCP/CLI/socket + `agent_tabs.rs`. **Eksikler:** Windows/Linux yok, dahili adblock yok, Safe Browsing yok, eklenti `activeTab+scripting` yetki genişlemesi, agresif Resource Governor / Blitz yok. |
| **[comonadhq/stanene](https://github.com/comonadhq/stanene/tree/a57ba17)** · `a57ba17` (`v0.1.7`) | `v0.1.7` · 57 commit · 0 ★ · 26 issue/PR (6 açık) | **`GPL-3.0-only`** (`LICENSE` 35.149 B) | macOS arm64 (`cef = "158"`, vendored Zed GPUI `ef075910`) | 430 dosya · Orbit'in yeniden adlandırılmış çatalı | Orbit ile aynı temel motor ve arayüz (ancak PR #23 ile ~15–20 commit geride). **Kritik eklemeler:** `pins.json`, `deny.toml`, `.gitleaks.toml`, `cef_bump.py`, `zed_bump.py`, `check_cef_patches.py`, `bench_budget.py` CI bellek kapısı, PR #16 (`management` izni sıyırma), PR #17 (FedCM Alloy çökme yaması), PR #21 (Chromium 158 medya istemi çökme yaması), `profile_folder.rs`, ADR-0005/0006, `licenses/agent-browser/NOTICE`. |
| **[bokuweb/gpui-cef](https://github.com/bokuweb/gpui-cef/tree/6b6a1d0)** · `6b6a1d0` | `v0.2.0` · 47 commit · 5 ★ · 16 PR (0 açık) | **`MIT OR Apache-2.0`** (`LICENSE-MIT` + `LICENSE-APACHE`) | macOS (CEF OSR) + Windows (`wry`/WebView2) · `cef = "151"` | 41 dosya · yalın gömme crate'i | Temiz, izinli lisanslı GPUI+CEF köprüsü (Orbit'in `crates/gpui-cef` kökeni!). OSR `OnPaint` + `OnAcceleratedPaint`, `CFRunLoopSource` tabanlı düşük gecikmeli `pump.rs` (#15), IME/dead-key/astral UTF-16 (#1,#2,#10,#12), AppKit klavye yönlendirmesi (#14), pano köken politikası (#8), açılır pencere/indirme/çökme olayları (#6), `wry` Windows taslağı. **Eksikler:** `cef = "151"` eski, native `NSView` yok, `devtools_pipe` yok, şifre yöneticisi/medya/eklenti köprüsü yok. |

### Birincil Depolarda Saptanan Kritik Teknik Bulgular (`VERIFIED`)
1. **Zero-Copy BGRA IOSurface Çözümü:** Faz 0.2'de stok GPUI `paint_surface`'ın yalnızca YCbCr 4:2:0 kabul ettiği saptanmıştı. Orbit/Stanene bunu 14,3 KiB'lık `patches/gpui-bgra-surfaces.patch` ile çözerek CEF'in 32-bit BGRA `IOSurface` karelerini kopyalamadan GPUI Metal katmanında yuvarlatılmış köşelerle çizebilmektedir.
2. **Çift Render Yolu (Native `NSView` vs OSR):** Orbit `crates/gpui-cef` hem OSR (`shared.rs`, GPUI üzerinde katmanlama için) hem de Native `NSView` (`native.rs`, sıfır kopyalı yerel Chromium compositor/IME/kaydırma için) destekler; tam ekran üzeri komut çubuğu için `patches/gpui-bare-popups.patch` kullanır.
3. **macOS Keychain & DRM/FairPlay Desenleri:** `app/src/keychain.rs` paylaşımlı `"Chromium Safe Storage"` yerine uygulamaya özel Keychain öğesi kullanır (Faz 0.2'deki imzasız bundle sorununun üretim çözümü). `app/src/browser/engines.rs` ise Widevine lisansı gerektiren Netflix/Spotify/Disney+ gibi akış sitelerini ve SSO giriş akışlarını macOS yerleşik `WKWebView` (FairPlay DRM) motoruna yönlendirir.
4. **Ajan Mimarisi Sınırı:** Orbit'in `crates/orbit-agent` + `app/src/agent/` bileşeni (erişilebilirlik anlık görüntüsü `vercel-labs/agent-browser` Apache-2.0'dan uyarlanmış) yalnızca çalışan masaüstü tarayıcı penceresini Unix soketi (`0600`, peer UID kontrolü) üzerinden sürer; bağımsız, hafif, headless/Tier 0 **Agent Daemon** ve **Resource Governor** içermez.
5. **Canlı Güncellik Kanıtı (`orbit#1`, `stanene#20`):** 12–13 Aralık 2026 itibarıyla Chrome Stable `160.0.8195.19` iken Orbit/Stanene CEF `158.0.6` (`Chromium 158.0.8127.89`) sürümünde kalmıştır — yani iki tam Chromium ana sürümü geridedir.

---

## 2. Görev Bazlı Ekosistem Bileşen Değerlendirmesi

| Bileşen | Doğrulanan Sürüm / Kaynak (13.12.2026) | Lisans | Rolümüz ve Karar |
|---|---|---|---|
| **Zed GPUI** | `gpui 0.3.0` / Zed `ef075910` | `Apache-2.0` (`ztracing` GPL-3.0 → no-op stub yaması ile temizlenir) | **REUSE (Vendored + 3 küçük yama):** Masaüstü arayüzü. `gpui-ztracing-stub.patch` GPL bulaşmasını keser; `gpui-bgra-surfaces.patch` sıfır kopyalı IOSurface verir. |
| **CEF & `cef-rs`** | `cef 158.1.1+158.0.7` (`tauri-apps/cef-rs`) · CEF `158.0.7` | `MIT OR Apache-2.0` (`cef-rs`) / `BSD-3-Clause` (CEF) / Chromium karışık | **REUSE (Doğrudan):** Tier 2 Chromium motoru. Özel CEF derlemesinden kaçın; stok ikililerle hızlı güvenlik güncellemesini koru. |
| **Blitz (`DioxusLabs/blitz`)** | `=0.3.0-beta.7` + `anyrender_vello_cpu 0.20.0` | `MIT OR Apache-2.0` · **Stylo `0.25.0` `MPL-2.0`** | **CONDITIONAL REUSE (Tier 1):** Faz 0.2'de 20 zengin belgede `103,7 MiB` (`−87,1%` işçi) doğrulandı; güvenilmez web için `B4` (belge başı OS sandbox) şart. |
| **Brave `adblock-rust`** | `adblock 0.13.7` (1,6M indirme) | **`MPL-2.0`** | **REUSE (Önerilen):** Tier 0 HTTP/parser ve Tier 2 istek kesicide yerel EasyList/uBO filtreleme; `MPL-2.0` dosya düzeyinde uyumludur. |
| **`vercel-labs/agent-browser`** | `cli/src/native/{snapshot,element}.rs` | **`Apache-2.0`** | **ADAPT (Referans/Türetme):** Erişilebilirlik ağacı kompakt anlık görüntüsü ve `@eN` referans eşleme modeli (Stanene `licenses/agent-browser/NOTICE` ile uyumlu). |
| **Rust MCP SDK (`rmcp`)** | `rmcp 3.13.0` (`modelcontextprotocol/rust-sdk`) | **`MIT`** | **REUSE / EVALUATE:** Standart MCP stdio/JSON-RPC sunucusu; Faz 1'de yalın sıfır-bağımlılık JSON-RPC veya `rmcp` ile uyumlu şema. |
| **HTML Ayrıştırma (`lol_html` / `scraper` / `html5ever`)** | `lol_html 3.0.3` (`BSD-3-Clause`), `scraper 0.29.0` (`ISC`) | İzinli | **REUSE (Tier 0):** OS-sandbox'lı `rb-parser-worker` içinde sınırlı bellekli akışsal HTML→semantik JSON/Markdown dönüşümü. |
| **Playwright MCP & Chrome DevTools MCP** | Upstream MCP protokol ve araç taksonomisi | `Apache-2.0` | **PATTERN REUSE:** Araç adlandırma, erişilebilirlik ağacı çıktısı ve CDP etkileşim kalıpları referans alınır; Node.js çalışma zamanı bağımlılığı taşınmaz. |
| **Lightpanda** | Zig/V8 headless ajan tarayıcısı | `AGPL-3.0` | **NO-GO (Lisans + Olgunluk):** AGPL-3.0 bulaşma riski ve sınırlı web uyumluluğu nedeniyle elendi; yalnızca performans referansı olarak izlenir. |
| **WPT (Web Platform Tests)** | `web-platform-tests/wpt` | `BSD-3-Clause` | **REUSE (Test Altyapısı):** Faz 2/3 web standartları gerileme doğrulama paketi. |
| **Sparkle** | Sparkle 2.x (macOS güncelleyici, EdDSA imzalı appcast) | `MIT` | **REUSE (macOS Dağıtım):** Orbit `xtask/src/sparkle.rs` modeliyle imzalı, delta destekli, geri alınabilir macOS güncellemeleri. |
