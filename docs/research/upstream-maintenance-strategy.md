# Faz 0.3 · Chromium / CEF Upstream Güvenlik Güncelleme ve Bakım Stratejisi

13 Aralık 2026 · **Canlı Uyarı Kanıtı (`VERIFIED`):** 12–13 Aralık 2026 itibarıyla Chrome macOS Stable **`160.0.8195.19`** sürümündeyken hem Orbit (`5e0e2dd`) hem Stanene (`a57ba17`) CEF `158.0.6` (`Chromium 158.0.8127.89`), Spotify CEF Stable ise `158.0.7` (`158.0.8127.108`) düzeyindedir ([`orbit#1`](https://github.com/emilnator/orbit/issues/1), [`stanene#20`](https://github.com/comonadhq/stanene/issues/20)). Bu iki ana sürüm farkı, upstream güncelleme disiplinini projenin en kritik operasyonel riski hâline getirir.

---

## 1. Özel CEF / Chromium Yamalarının Gerçek Maliyeti (`VERIFIED`)

Orbit'in `docs/codecs.md` ve `docs/cef-158.md` kayıtlarından doğrulanan gerçek donanım ve bakım maliyetleri:

| Maliyet Kalemi | Stok CEF (`cef-rs` + Spotify ikilisi) | Özel Yamalı / Codec'li CEF Derlemesi |
|---|---|---|
| **İlk derleme süresi** | `~1 dk` (ikili indirme + SHA1 doğrulama) | **~3 saat** (Apple Silicon M-serisi, 18–32 GB RAM) |
| **Disk gereksinimi** | `~1,2 GB` (`.cache/cef-*`) | **140–200 GB** (artımlı bağlamada tek adımda `62 GB` geçici disk!) |
| **Artımlı yama derlemesi** | Yok | **~38 dk** + `70 GB` boş disk |
| **Hosted CI (`macos-14/26`)** | **Çalışır** | **ÇALIŞMAZ** (disk, 6 saat zaman aşımı ve Xcode sürüm uyumsuzluğu) |
| **Her Chromium ana sürümünde yama riski** | `0` C++ yaması | **Yüksek** — Örn. `chromium-save-prompt-seam.patch`, Chromium 158'de `ManagePasswordsUIController`'ın `TabFeatures`'a taşınmasıyla kırılıp elle rebase edildi (`docs/cef-158.md`). |
| **Hukuki / Patent Riski** | Yok (VP9/AV1/Opus) | FFmpeg yazılım H.264/AAC patent havuzu belirsizliği |

### Temel Politika
1. **Varsayılan: Stok CEF (`cef-rs` + doğrulanmış Spotify/upstream CEF binary).** Genel API ile güvenli biçimde çözülebilen hiçbir şey için özel CEF/Chromium C++ yaması açılmaz.
2. **Sıfır-güvenlik-gecikmesi kuralı:** Özel codec veya görsel özellik (örn. `cef-media-float.patch`) uğruna Chromium güvenlik güncelleme sıklığı **asla** feda edilmez.
3. **Yalnızca dar, denetlenebilir yama istisnası:** Eğer gelecekte tek bir kritik güvenlik/parite özelliği (örn. Chrome runtime dışı parola istemi veya WebAuthn) stok API ile çözülemiyorsa, yama ≤ 300 satır, `check_cef_patches.py` ile otomatik bağlam doğrulamalı olmalı ve yama kırıldığında tarayıcı stok CEF'e zarifçe düşerek güvenlik güncellemesini geciktirmemelidir (Orbit'in `dlsym` tabanlı opsiyonel `passwords.rs` deseni).

---

## 2. Otomatik Tespit ve Güncelleme Hattı (Stanene `cef_bump` + `pins.json` Modeli)

Stanene'nin `pins.json`, `scripts/cef_watch.py`, `scripts/cef_bump.py`, `scripts/zed_bump.py`, `scripts/check_cef_patches.py` ve `scripts/bench_budget.py` otomasyon kalıpları (temiz yeniden yazım veya uygun lisanslı araçlarla) şu 5 aşamalı hatta uygulanır:

1. **Günlük Otomatik Tarama (CI Cron — sıfır gizli bilgi):**
   - Chrome Releases API (Stable macOS/Windows), Spotify CEF CDN indeksi ve `crates.io` (`cef` / `cef-dll-sys`) her 24 saatte karşılaştırılır.
   - Yeni güvenlik yaması (CVE / Chromium point release) tespit edildiğinde otomatik GitHub Issue (`security-gap`) ve `pins.json` güncelleme PR'ı açılır.
2. **Yama ve Tedarik Zinciri Kapısı:**
   - `cargo deny check` (`advisories`, `licenses`, `sources`), `cargo audit` (RustSec), SHA-256 / SHA-1 ikili doğrulaması ve aktif yama varsa bağlam benzersizlik kontrolü (`check_cef_patches` deseni).
3. **Otomatik Doğrulama Paketi:**
   - B1/B4 güvenlik negatif testleri + 49 adımlı smoke test (`scripts/smoke_test.py` deseni) + çevrimdışı açılış/RAM gerileme kapısı (`bench_budget.py` deseni: 1 sekme ve 10 sekme üst bütçe kilidi).
4. **Kademeli Yayın ve Rollback Güvenliği:**
   - Motor yükseltmesinden önce profil otomatik yedeklenir (`backup-profile` deseni; Chromium profil şeması geriye uyumlu değildir!).
   - macOS güncellemeleri Sparkle EdDSA imzalı appcast + delta paketleriyle dağıtılır; dSYM'ler ve UUID listesi yerel/CI arşivinde saklanır.
5. **Bayat / Savunmasız Motor Görünürlüğü (Zorunlu):**
   - Tarayıcı içinde (`About` ekranı ve bayat sürüm eşiği aşıldığında gizlenemeyen durum çubuğu uyarısı) gömülü Chromium sürümü ile güncel Chrome Stable farkı şeffafça gösterilir.
   - Bilinen yüksek/kritik (CVSS ≥ 7.0 veya aktif istismar edilen zero-day) bir Chromium açığı yamalanmadan geçen süre **7 günü** aşarsa uygulama *"Güvenlik güncellemesi bekleniyor"* uyarısı gösterir.

---

## 3. Güvenlik Güncelleme SLA Hedefleri

| Olay Sınıfı | Tespit Süresi | Yama / Paketleme Hedefi | Özel Yama Kırılırsa Davranış |
|---|---|---|---|
| **Aktif istismar edilen Chromium Zero-Day (KEV)** | ≤ 12 saat | CEF ikilisi çıktığı andan itibaren **≤ 24 saat** | Tüm opsiyonel yamalar kapatılır, derhal stok CEF acil sürümü çıkarılır |
| **Yüksek/Kritik Chromium CVE (point release)** | ≤ 24 saat | CEF ikilisi çıktığı andan itibaren **≤ 72 saat** | Kırık opsiyonel yama geçici devre dışı bırakılır, güvenlik yaması bloklanmaz |
| **Chromium Ana Sürüm (Milestone bump)** | ≤ 48 saat | `cef-rs` yayını sonrası **≤ 7 gün** | Profil yedeği + 49 smoke test + bellek bütçe kapısı zorunlu |
| **CEF Upstream > 14 gün Chrome Stable gerisindeyse** | Otomatik uyarı | Kullanıcıya açık güvenlik durumu bildirimi + geçici olarak haricî güncel Chrome kullanma önerisi | Gizlenmez; sahte güncellik iddiası yapılmaz |

---

## 4. GPUI / Zed ve Blitz Bağımlılık Güncelleme Politikası

- **Zed / GPUI:** `pins.json` ile sabit commit SHA'da tutulur; yalnızca 3 yama (`gpui-bgra-surfaces`, `gpui-ztracing-stub`, `gpui-bare-popups` veya eşdeğerleri) taşınır ve aylık/ihtiyaç bazlı yükseltilir (`zed_bump` deseni). `gpui-ztracing-stub` her yükseltmede `cargo tree` ile GPL-3.0 `ztracing` sızıntısına karşı doğrulanır.
- **Blitz (`=0.3.0-beta.7`):** Beta API kırılmalarına karşı tüm `blitz-*` paketleri birebir aynı sürümde sabitlenir; Stylo `MPL-2.0` güncellemeleri RustSec + fuzzing regresyon paketi geçtikten sonra alınır.
- **`adblock-rust` & Filtre Listeleri:** Kural motoru çeyreklik güncellenir; EasyList/uBO filtre listeleri imzalı/checksum doğrulamalı olarak uygulama ikilisinden bağımsız güncellenir.
