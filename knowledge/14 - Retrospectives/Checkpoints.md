---
id: p0-checkpoints
title: "Checkpoints"
type: execution
status: recorded
owner: lead
provider: Codex
model: gpt-6.3-astra
created: 2026-12-13
updated: 2026-12-13
confidence: scoped
evidence: "See linked records"
related: ["[[Home]]"]
tags: [phase0]
---
# Checkpoints
- C0 · 13 Aralık 2026 01.53 TSİ. Başlangıç 61f891b. Ek SHA256 3e6d22fa8b4a5c678f41de796bacd066ad9960e746beda17d25960970f375b57. Kök dosyası eksikti, ek aynen alındı. [[Tasks]] grafiğini izle.
- C1 · Chrome pipe tek sekme sayaç ön kontrolü geçti, mach_timebase_info 125/3. Seri test başladı. Yeniden başlatmada tamamlanmış 100 sekme satırlı dosyalar atlanır. Kısmi dosyaları yeni koşudan önce ayrı dizine taşı.
- C2 · 02.03 TSİ. İlk koşular bitti. 270 basamak doğrulandı. [İnceleme](../../docs/research/independent-review.md) sonrası audit ve çalıştırıcı düzeltildi, 19 ayrı belge tekrar açıldı. Önceki C1 devam davranışı eskidi. Tam kayıtları taşı, yeni .ok kuralı için [protokol](../../docs/research/09-benchmark-methodology.md) kullan.
- C3 · ed6a7ae sonrası P6b ve karar paketi. Koşu sırası [09](../../docs/research/09-benchmark-methodology.md). Önce git status, [[Tasks]], [[Providers]] ve [[Questions]] oku. Güvenlik, maliyet ve kalıcı değişiklik sınırlarını koru. Yeni kanıtta eski kaydı superseded olarak işaretle, replacement bağlantısı ve tarih ekle. Yerel branch research/phase-0. Üretim yok.

Son kontrol · python3 benchmarks/check.py ve python3 benchmarks/validate.py. Kök sözleşme SHA-256, 16 rapor, 5 ADR, göreli bağlantılar, wikilink, kontrast, örnek sayıları ve durum kaybı doğrulandı. Dış bağlantıların tamamı yeniden taranmadı.
- C4 · 13.12.2026 03.00 TSİ. [[Debloat vs Rebuild]] bağımsız sorgulaması. 17316de ön savları kritik kontrolden geçmeden kullanma. Yeni veriler benchmarks/challenge. Kasa kaydı EVREN, araştırma Gemini, ölçüm doğrulama Codex. İlk EVREN çağrısında CR harcaması netleşince iptal istendi, kullanıcı sonradan 25M günlük kota içinde kullanım izni verdi. Gerçek harcama bilinmiyor. Phase 0.1 başlamadı.
- C5 · 13.12.2026. Phase 0.1 izole ölçüm turu. Rust `1.100.1`, CEF `158.0.7+g8900448`, Servo `v0.9.0-d3c09dcb1`, GPUI `0.3.0`; Apple M6 / macOS 27.2.1 arm64. Ana bulgular: boş renderer 16,7–22,8 MiB; E3 aynı-site 813,7→533,9 MiB (~%34,6); K1b tüm discard 817,5→341,6 MiB (~%58,26); K2 snapshot 2.672 B, form/kaydırma %100; GPUI kabuk 30,88 MiB, 20 sekme naif CEF 1.300,22 MiB (+%59,1); Servo arm64 sandbox panik, statik okuyucu 12 makale 31,92 MiB. Ayrıntı [[Phase 0.1 Renderer and Lifecycle]], [[Phase 0.1 Engines and GPUI CEF]], [[Phase 0.1 Modular Core]]. Üretim kodu başlatılmadı; modüler çekirdek PROPOSED. Sonraki kapı Phase 0.2 (Windows CEF sandbox, filtre A/B, restore p95 ≤500 ms).
