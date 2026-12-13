# Faz 0.3 · Lisans Mimarisi, Copyleft Sınırları ve Dağıtım Yükümlülükleri

13 Aralık 2026 · Bu belge mühendislik ve lisans uyum çerçevesini tanımlar (hukuki danışmanlık değildir; kamu dağıtımı öncesi belirsiz copyleft/patent noktaları dağıtım kapısı olarak tutulur).

İlgili belgeler: [Kaynak Köken Envanteri](../../SOURCE_PROVENANCE.md) · [Üçüncü Taraf Lisanslar](../../THIRD_PARTY_LICENSES.md) · [NOTICE](../../NOTICE) · [SBOM](sbom-phase03.json) · [Foundation Kararı](foundation-decision.md).

---

## 1. Kritik Hukuki Gerçek: Klasör Ayrımı GPL Sınırı Kurmaz

`emilnator/orbit` (`5e0e2dd`) ve `comonadhq/stanene` (`a57ba17`) **bütün çalışma alanları boyunca `GPL-3.0-only`** lisanslıdır.
- **Statik veya dinamik bağlama:** GPL-3.0 kodu içeren herhangi bir Rust crate'i (ör. Orbit'in `crates/gpui-cef`, `app/`, `crates/orbit-agent` kodu) ile statik olarak bağlanan veya aynı adres alanında birleştirilmiş ikili oluşturan bir uygulama **bütünüyle GPL-3.0-only türetilmiş eseri** sayılır. Böyle bir ikiliye `MIT OR Apache-2.0` etiketi **basılamaz**.
- **Köken bildirimi yeniden lisanslama hakkı vermez:** Orbit ve Stanene `licenses/gpui-cef/LICENSE-{MIT,APACHE}` dosyalarını taşır, ancak kendi ekledikleri kodlar (`native.rs`, `devtools_pipe.rs`, `extensions.rs`, `app/` vb.) `GPL-3.0-only` altındadır ([Eklenti Güvenliği — 5 Satırlık Çapraz Kontrol](extension-compatibility-security.md)). Yalnızca `bokuweb/gpui-cef` (`6b6a1d0`) özgün deposundan alınan kod `MIT OR Apache-2.0` altındadır.
- **Zed `ztracing` istisnası:** Zed deposundaki `ztracing` / `zlog` / `ztracing_macro` paketleri `GPL-3.0-or-later` lisanslıdır; GPUI'nin kendisi `Apache-2.0`'dır. İzinli lisanslı derlemelerde `ztracing` mutlaka derleme grafiğinden temiz no-op stub ile çıkarılmalı ve `cargo deny` / `cargo tree` ile sıfır GPL bağımlılığı doğrulanmalıdır.

---

## 2. Önerilen İki Sınırlı (Dual-Boundary) Lisans Mimarisi

| Sınır / Dağıtım Birimi | Lisans (SPDX) | İçerik ve Bağımlılık Kuralı | Süreç / Bağlantı Sınırı |
|---|---|---|---|
| **Sınır A · Bağımsız Çekirdek, Agent Daemon, Governor, CLI & SDK** (`crates/rb-*`) | **`MIT OR Apache-2.0`** *(önerilen; kullanıcı onayıyla kilitlenir)* | %100 özgün Rust kodu + yalnızca izinli (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Zlib`) veya dosya düzeyinde zayıf copyleft (`MPL-2.0`: `adblock-rust`, opsiyonel `stylo`) bağımlılıklar. **Sıfır GPL/AGPL bağımlılığı** (`deny.toml` ile zorunlu). | Bağımsız yürütülebilir ikililer (`rb-agent-daemon`, `rb-cli`, `rb-parser-worker`) ve kütüphaneler. Masaüstü tarayıcıyla yalnızca belgelenmiş süreç-dışı IPC (Unix domain socket / stdio JSON-RPC) üzerinden konuşur. |
| **Sınır B · Masaüstü Tarayıcı Uygulaması (Birincil Yol — Temiz İzinli)** | **`MIT OR Apache-2.0`** *(üçüncü taraf MPL-2.0/Apache-2.0/BSD bildirimleriyle)* | `bokuweb/gpui-cef` (`MIT OR Apache-2.0`, `cef 158`'e yükseltilmiş) + `zed/gpui` (`Apache-2.0`, `ztracing` hariç) + CEF (`BSD-3-Clause`/Chromium) + `adblock-rust` (`MPL-2.0`) + Blitz (`MIT OR Apache-2.0` + Stylo `MPL-2.0`) + Sparkle (`MIT`). **Sıfır Orbit/Stanene GPL-3.0 kaynak kodu.** | Tek izinli lisanslı masaüstü paketi; MPL-2.0 dosyalarındaki değişiklikler MPL-2.0 altında paylaşılır, ayrı dosyalar otomatik MPL olmaz ([Mozilla FAQ S8–11](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)). |
| **Sınır B-Alternatif · Eğer Orbit/Stanene GPL-3.0 Kodu Doğrudan Alınırsa** | **`GPL-3.0-only`** *(tüm masaüstü uygulaması)* | Orbit/Stanene kaynak kodundan türetilen herhangi bir masaüstü ikilisi. | Ayrı repository veya açıkça işaretlenmiş GPL-3.0 dağıtım paketi; tüm tam kaynak kodu + derleme betikleri GPL-3.0 uyarınca sunulur. Sınır A (`rb-agent-daemon`) ile yalnızca **ayrı süreç, belgelenmiş genel IPC protokolü** üzerinden haberleşir (aynı ikilide bağlanmaz). |

---

## 3. Üçüncü Taraf Dağıtım Yükümlülükleri ve Engelleyici Belirsizlikler

1. **`MPL-2.0` (`stylo 0.25.0`, `adblock 0.13.7`):** Dosya düzeyinde copyleft. Bu paketlerde yapılan kaynak değişiklikleri MPL-2.0 altında erişilebilir kılınmalı, bildirimler korunmalı ve alıcılara kaynak erişim yolu `About / Libraries & Licenses` sayfasında gösterilmelidir.
2. **CEF & Chromium (`BSD-3-Clause` + yüzlerce üçüncü taraf bileşen):** Her dağıtımda `THIRD_PARTY_NOTICES.txt` ve Chromium `CREDITS.html` paket içine konulmalı ve tarayıcının `About / Libraries & Licenses` ekranından doğrudan erişilebilir olmalıdır.
3. **FFmpeg (`LGPL-2.1`) ve Tescilli Codec Patentleri (H.264, AAC) — KAMU DAĞITIM ENGELİ:**
   - Stok CEF yalnızca açık codec'leri (VP9, AV1, Opus) içerir — patent riski **yoktur**.
   - Özel `proprietary_codecs=true ffmpeg_branding=Chrome` derlemesi H.264/AAC yazılım çözücüleri için patent havuzu belirsizliği ve LGPL-2.1 yeniden bağlama yükümlülüğü doğurur ([Orbit `docs/codecs.md`](https://github.com/emilnator/orbit/blob/5e0e2dd/docs/codecs.md)).
   - **Politika:** Patent/lisans yetkisi alınmadan özel codec'li kamu ikilisi **dağıtılmaz**; bu belirsizlik bağımsız Stage C ve stok-CEF Stage D geliştirmelerini durdurmaz.
4. **Widevine DRM:** Google CDM sözleşmesi olmadan paketlenemez; macOS'ta yasal `WKWebView` (FairPlay) yönlendirmesi kullanılır.
5. **Kopyalama Yasağı:** Lisansı belirsiz, `ALL RIGHTS RESERVED` veya yeniden kullanım hakkı doğrulanmamış hiçbir kaynak kodu repoya kopyalanmaz; tüm orijinal telif ve lisans başlıkları korunur.
