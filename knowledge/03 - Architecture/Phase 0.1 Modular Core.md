---
id: p01-modular-core
title: "Phase 0.1 Modular Core"
type: architecture
status: proposed
owner: lead
provider: EVREN
model: evren/deepseek-v4.1-flash
created: 2026-12-13
updated: 2026-12-13
confidence: proposed
evidence: "docs/research/phase01-modular-core.md"
related: ["[[Home]]", "[[Architecture]]", "[[Phase 0.1 Renderer and Lifecycle]]", "[[Phase 0.1 Engines and GPUI CEF]]", "[[Security]]"]
tags: [phase0.1, architecture, rust, workspace]
---
# Phase 0.1 Modular Core

[[Home]] · [[Architecture]] · [[Security]] · [[Phase 0.1 Renderer and Lifecycle]] · [[Phase 0.1 Engines and GPUI CEF]] · [[ADR]]

[Ana araştırma](../../docs/research/phase01-modular-core.md) · [Tehdit modeli](../../docs/research/08-threat-model.md) · [Motor bulguları](../../docs/research/phase01-engines-and-gpui-cef.md) · [Yaşam döngüsü](../../docs/research/phase01-renderer-and-lifecycle.md) · [İnceleme](../../docs/research/phase01-independent-review.md)

## Tez
Tek Rust çekirdek, üç ince ürün yüzeyi: **Agent Daemon** (Phase 1), **Governor Host** (Phase 1.5 köprüsü), **GPUI Masaüstü Tarayıcı** (Phase 2). Politika, oturum, bütçe ve yaşam döngüsü kodu sıfır atıkla taşınır.
## Crate sınırları
| Crate | Sorumluluk | Kritik kural |
|---|---|---|
| `rb-core` · `rb-engine-api` | Tipler, olay şeması, `BrowserEngine`/`LifecycleControl` sözleşmeleri | Sıfır I/O; yıkıcı purge trait'te yasak |
| `rb-policy` · `rb-session` | Egress/SSRF, korumalı sekmeler, audit; partition izolasyonu, şifreli K2 | Fail-closed; parola/gizli alan snapshot dışı |
| `rb-governor` | Global bütçe, OS pressure, kademeli yaşam döngüsü | 30 sn histerezis; E3 + K2 mantığı |
| `rb-extractor` | Kısıtlı HTTP, `html5ever`, semantik diff, okuyucu DOM | JS çalıştırmaz; ~0,09 MiB/sekme |
| `rb-engine-cdp` · `rb-engine-cef` · `rb-agent-daemon` · `rb-desktop-gpui` | Adaptörler ve ürün yüzeyleri | CDP boşta 0 MiB; CEF ≤5 sıcak view; 1 sekme ~277 MiB |
## Naif CEF tuzağının çözümü
- **Statik/okuyucu sekme:** `rb-extractor` sıfır Chromium ile ~0,09 MiB/sekme; **sıcak havuz ≤3–5** CEF view aynı-site E3 paylaşımı yapar, siteler arası Site Isolation korunur.
- **Ilık (60 sn, Class E):** freeze + güvenli GC, 0 durum kaybı. **Soğuk (K-Hibrit):** ~140 B snapshot → `CefBrowser` tamamen kapatılır, renderer + `IOSurface` serbest; restore'da kaydırma/form ~1 ms.
Phase 0.2 kapıları kapanmadan Phase 1 üretim yok: Windows CEF sandbox, filtre A/B, restore p95 ≤500 ms, sıcak havuz. Bu bir **PROPOSED** kayıt. [[Tasks]] · [[Decisions]]
