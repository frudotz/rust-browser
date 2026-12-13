---
id: p01-renderer-lifecycle
title: "Phase 0.1 Renderer and Lifecycle"
type: research
status: reviewed
owner: lead
provider: EVREN
model: evren/deepseek-v4.1-flash
created: 2026-12-13
updated: 2026-12-13
confidence: measured
evidence: "benchmarks/phase01/lifecycle_results.json"
related: ["[[Home]]", "[[Efficiency]]", "[[Phase 0.1 Engines and GPUI CEF]]", "[[Phase 0.1 Modular Core]]", "[[Debloat vs Rebuild]]"]
tags: [phase0.1, performance, renderer, lifecycle]
---
# Phase 0.1 Renderer and Lifecycle

[[Home]] · [[Efficiency]] · [[Debloat vs Rebuild]] · [[Phase 0.1 Engines and GPUI CEF]] · [[Phase 0.1 Modular Core]]

[Ana araştırma](../../../docs/research/phase01-renderer-and-lifecycle.md) · [Protokol](../../../benchmarks/phase01/README.md) · [Ham veri](../../../benchmarks/phase01/lifecycle_results.json) · [Bekleme](../../../benchmarks/phase01/sustained_dwell.json) · [Simülasyon](../../../benchmarks/phase01/predictive_sim.json)

## Soru
Phase 0'da 100 sekmeli koşuda belleğin **%71,5'i** arka plan renderer süreçleriydi; Chrome Memory Saver neden yetmiyor ve %50 hedefi hangi sınıfta mümkün?
## VERIFIED · Chromium 158 kaynağı
- Bekleme süreleri sabit: `kConservative` 6 sa, `kMedium` 4 sa, **`kAggressive` 2 sa** (`memory_saver_mode_policy.cc`).
- DevTools, form/düzenleme, ses, WebRTC, PDF ve sabit sekmeler tahliye dışı (`discard_eligibility_policy.cc`); 32 GiB'de 20–100 sekmede proaktif tahliye tetiklenmedi.
## MEASURED · Anatomi ve sınıflar (n=5, headed Chrome 158)
- Boş sayfa bile **16,7–22,8 MiB**: PartitionAlloc ~11 + V8/Oilpan ~2,6 + dyld/sayfa tablosu ~4,6 MiB; headed–headless farkı yalnız +27,03 MiB (+%2,1).
- `E1` Freeze %0,93 · `E2` +GC+Pressure %5,62 · `E3` aynı-site **%34,60** (27→12 renderer, %100 canlı).
- `K1a` korumalı discard %48,32 · `K1b` tüm discard %58,26 (JS heap kayıp) · `K2` snapshot+restore %58,26, 19 snapshot **2.672 B**; `notes` 5/5, JS 0/25, kaydırma yalnız 2 sekmede (genel %100 çıkarılamaz).

> [!WARNING]
> CDP `Memory.forciblyPurgeJavaScriptMemory` V8 bağlamını kalıcı yok eder; **Class E'de geçersizdir** ve trait düzeyinde yasaklanmalıdır.

## INFERRED · Politika
Kademeli tahminli hibernasyon, LRU-15dk'ya yakın RAM tasarrufuyla 10 dk içi yanlış dönüşleri ~%69 azaltır (`17,8` vs `57,0`). %50 Class E'de ulaşılamaz; **E3 + K2 + statik okuyucu** ile mümkündür ve K/K-Hibrit etiketlenmelidir; %70 yalnız 50–100 sekme + okuyucuda koşulludur. Sandbox, Site Isolation, TLS ve Safe Browsing gevşetilmedi; parola/gizli alan/token K2 dışı. [[Security]] · [[Phase 0.1 Modular Core]]
