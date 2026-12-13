# Faz 0.3 · Orbit vs. Stanene Kaynak Kodu ve Commit Düzeyinde Karşılaştırma

13 Aralık 2026 · **İncelenen sabit commit'ler:**
- **Orbit:** [`emilnator/orbit@5e0e2dd`](https://github.com/emilnator/orbit/commit/5e0e2dd) (`v0.1.10`, 35 commit, 440 dosya, `GPL-3.0-only`)
- **Stanene:** [`comonadhq/stanene@a57ba17`](https://github.com/comonadhq/stanene/commit/a57ba17) (`v0.1.7`, 57 commit, 430 dosya, `GPL-3.0-only`)

**Temel Bulgu (`VERIFIED`):** Stanene bağımsız ikinci bir tarayıcı **değildir**. GitHub'da `fork=false` görünmesine ve ortak commit SHA sayısı `0` olmasına karşın (`docs/adr/0001-the-rename-runs-outside-the-fork.md`), Stanene Orbit'in yeniden adlandırılmış bir çatalıdır (168 dosya bayt-bayt özdeş, 199 dosya marka/paket yeniden adlandırması veya küçük yamalarla değiştirilmiştir). İki depo **tek bir upstream soy ağacı** olarak sayılmalıdır.

---

## 1. Gerçek Kod Farklılıkları Matrisi (Commit ve Dosya Düzeyi)

| Alan | Orbit (`5e0e2dd`, `v0.1.10`) | Stanene (`a57ba17`, `v0.1.7`) | Hangisi Daha Güncel / Güvenli? |
|---|---|---|---|
| **Masaüstü Tarayıcı ve Ajan Çekirdeği** | **~15–20 commit önde:** `app/src/browser/agent_tabs.rs` (1.028 satır — ajanlar kendi sekmelerinde ve yalnızca izinli Space'lerde çalışır, `204c8a3`), `app/src/pip_window.rs` (390 satır), `webkit_icon.rs` (659 satır), gölge DOM/iframe tıklama doğrulaması (`e28de3e`), kayan sayfalarda tıklama (`69ee382`), çoklu profil geçmiş temizliği (`4ee544d`), Google/claude.ai giriş çökme düzeltmesi (`0db2055`). | PR `#23` (*sync: merge 15 upstream commits*) hâlâ **AÇIK**; Orbit `v0.1.5`–`v0.1.10` arasındaki çekirdek hata düzeltmeleri ve `agent_tabs.rs` henüz birleştirilmemiş. | **Orbit** (ürün özellikleri ve ajan sekmesi izolasyonu) |
| **Eklenti Güvenlik Sertleştirmesi** | `management` izni eklenti hazırlığında bırakılıyor; `SECURITY.md` bunu açık risk olarak listeliyor. | **PR `#16` (`d60e370`):** Eklenti hazırlama (staging) sırasında `management` iznini sıyırarak bir eklentinin diğerlerini kapatmasını engeller. **PR `#9` (`bb97a0c`):** Güvenlik sertleştirmesi ve başlıklar. | **Stanene** (eklenti sertleştirme yamaları alınmalı) |
| **CEF 158 Kararlılık Yamaları** | Chromium 158 temel geçişi (`8dec3ea`), ancak FedCM ve medya istemi Alloy çökme yamaları yok. | **PR `#17` (`e6c97d5`):** Alloy çökmesini önlemek için browser sürecinde FedCM'yi kapatır. **PR `#21` (`a57ba17`):** Chromium 158 medya istemi çökmelerini düzeltir. | **Stanene** (Alloy 158 çökme düzeltmeleri alınmalı) |
| **Upstream Güncelleme & Supply-Chain Otomasyonu** | Yalnızca `scripts/cef_watch.py` ve `.github/workflows/cef-watch.yml` (issue açar). `deny.toml` ve `pins.json` yok. | **`pins.json`**, **`deny.toml`**, **`.gitleaks.toml`**, **`scripts/cef_bump.py`** (903 satır), **`scripts/zed_bump.py`**, **`scripts/check_cef_patches.py`** (238 satır), **`scripts/check_pins.py`**, **`scripts/bench_budget.py`** (955 satır — CI bellek/açılış bütçe kapısı!). | **Stanene** (açık ara üstün CI/güvenlik/sürüm otomasyonu) |
| **Profil İçe Aktarma & Telemetri** | Chrome/Arc/Safari/Firefox içe aktarıcı (`app/src/browser_import/`); PostHog telemetri. | Ek olarak **`app/src/browser_import/profile_folder.rs`** (PR `#11`), opt-in AB PostHog + Sentry (`088822f`), açık Safe Browsing yokluğu bildirimi (`ADR-0005`). | **Stanene** (profil klasörü içe aktarıcı + şeffaf gizlilik) |
| **Windows / Linux / `wry` Durumu** | `crates/gpui-cef/src/platform/wry/mod.rs` (401 satır) hâlâ ağaçta, ancak `app/` macOS odaklı. | `wry/mod.rs` silinmiş; tamamen `aarch64-apple-darwin` hedefli (`deny.toml`). | İkisi de macOS-only (Windows `BLOCKED`) |
| **Benchmark Kayıtları** | Gerçek donanım karşılaştırmaları (`docs/benchmarks/2026-11-25-*.json`: Orbit `0,21 s` açılış, `464 MB` boşta, `1.494 MB` 10 site vs Chrome `1.663 MB`). | Çevrimdışı CI kalibrasyonu (`scripts/bench_budget.py`, `macos-26`: 1 sekme `290–308 MB`, 10 sekme `597–601 MB`, bütçe kapısı `<= 370 / 750 MB`). | **Birleştirilmeli** (Orbit gerçek web + Stanene CI kapısı) |
| **Açık PR'lar (Upstream Değeri)** | PR `#6` (macOS `AXRole` okunduğunda CEF erişilebilirliğini otomatik açma — çok değerli!), PR `#7`/`#8` (stok CEF smoke test düzeltmeleri). | Issue `#20` (Chrome 158 güvenlik boşluğu uyarısı), PR `#22` (dSYM UUID doğrulaması). | **Orbit PR `#6`** erişilebilirlik için kritik |

---

## 2. Ortak Eksikler (İki Depo da Çözmüyor)

1. **Lisans Kısıtı (`GPL-3.0-only`):** Her iki proje de `GPL-3.0-only` altındadır; kodlarını doğrudan kopyalamak veya statik bağlamak türetilmiş uygulamayı GPL-3.0 yükümlülüğüne sokar ([Lisans Mimarisi](license-architecture.md)).
2. **Eklenti Güvenlik Boşlukları:** Her ikisi de CEF Alloy + shim köprüsü kullanır; `activeTab+scripting` genişlemesi, `installed.json` imzasızlığı, eksik Chrome Web Store yayıncı kanıtı (publisher proof) ve `--load-extension` profil-geneli yükleme mimarisi ortaktır ([Eklenti Güvenliği](extension-compatibility-security.md)).
3. **Kaynak Verimliliği (%50 Hedefi):** Orbit'in kendi ölçümünde 10 sitede RAM `1.494 MB` (Chrome `1.663 MB`'ye göre yalnızca `%10,2` daha az); `idle.rs` `MOST_AWAKE = 10` ile tutucu davranır, OS bellek baskısı sinyallerini ve WebSocket/Web Audio korumalarını izlemez, yerel `adblock-rust` ve Tier 1 Blitz okuyucu motoru yoktur.
4. **Bağımsız Headless Agent Daemon Yokluğu:** `orbit-agent` / `stanene-agent` yalnızca açık masaüstü uygulamasını sürer; bağımsız çalışan, düşük kaynaklı Tier 0 HTTP/parser + CDP/MCP Resource Governor daemon'ı bulunmaz.
5. **Çapraz Platform (Windows/Linux):** Her iki proje de pratikte yalnızca macOS arm64 üzerinde doğrulanmıştır.

---

## 3. En Güncel ve Güvenli Birleşim Kuralı

Eğer bu soy ağacından bir masaüstü temeli (Stage D) veya tasarım desenleri alınacaksa:
- **Taban referansı:** **Orbit `5e0e2dd` (`v0.1.10`)** + Orbit PR `#6` (erişilebilirlik) — çünkü ürün ve `agent_tabs.rs` kodu 15–20 commit öndedir.
- **Stanene'den cherry-pick edilecek yamalar:** `d60e370` (`management` sıyırma), `e6c97d5` (FedCM çökme düzeltmesi), `a57ba17` (Chromium 158 medya istemi düzeltmesi), `pins.json` / `deny.toml` / `cef_bump.py` / `check_cef_patches.py` / `bench_budget.py` otomasyon kalıpları.
- **Önemli sınır:** Bağımsız **Rust Agent Daemon + Resource Governor + Tier 0 Parser** (Stage C) kesinlikle sıfırdan ve temiz izinli lisansla (`MIT OR Apache-2.0`) yazılır; GPL-3.0 Orbit/Stanene kodu çekirdek daemon'a karıştırılmaz.
