---
id: p01-engines-gpui-cef
title: "Phase 0.1 Engines and GPUI CEF"
type: research
status: reviewed
owner: lead
provider: EVREN
model: evren/deepseek-v4.1-flash
created: 2026-12-13
updated: 2026-12-13
confidence: measured
evidence: "benchmarks/phase01/dual_engine_results.json"
related: ["[[Home]]", "[[Engines]]", "[[Phase 0.1 Renderer and Lifecycle]]", "[[Phase 0.1 Modular Core]]", "[[Rust]]"]
tags: [phase0.1, engines, gpui, cef, servo]
---
# Phase 0.1 Engines and GPUI CEF

[[Home]] · [[Engines]] · [[Rust]] · [[Phase 0.1 Renderer and Lifecycle]] · [[Phase 0.1 Modular Core]]

[Ana araştırma](../../../docs/research/phase01-engines-and-gpui-cef.md) · [Protokol](../../../benchmarks/phase01/README.md) · [GPUI kabuğu](../../../poc/gpui-cef/src/main.rs) · [CEF host](../../../poc/gpui-cef/cef_host/main.mm) · [Ham veri](../../../benchmarks/phase01/gpui_shell_results.json) · [Servo](../../../benchmarks/phase01/servo_results.json) · [Çift motor](../../../benchmarks/phase01/dual_engine_results.json)

Ortam: Rust `1.100.1`, GPUI `0.3.0`, CEF `158.0.7+g8900448`, Chrome `158.0.8127.108`, Servo `v0.9.0-d3c09dcb1`.
## MEASURED · GPUI 0.3.0 kabuk (WP4a)
- `runtime_shaders` ile tam Xcode olmadan derlendi: 577 crate, ilk release 35 sn, artımlı 0,52 sn.
- 1280×800 Metal penceresi: **30,88 MiB**, sıcak açılış **45,11 ms**, release ikili **10,56 MiB**; kazanç Blink ve arka plan servislerinin taşınmamasından.
## MEASURED · CEF 158.0.7 Alloy (WP4b)
- macOS Seatbelt fail-closed doğrulandı: paket dışı framework `dlopen`'ı reddedildi; `cp -cR` ile içeri alınınca `--no-sandbox` olmadan çalıştı.
- 1 sekme **246,41 MiB** (Chrome ~309, −%20,3); 20 sekme naif çoklu-view **1.300,22 MiB** (+%59,1), GPU 341,5 MiB.

> [!WARNING]
> Arka plan `CefBrowser`'ları yalnız gizlemek GPU'yu 3,1× şişirir. Kazanç yalnızca **aktif görünüm + ≤3–5 sıcak view + soğuk sekmelerde tam imha ve K2 restore** ile sağlanır.

## MEASURED · Servo, alternatifler, tek/çift motor (WP5)
- **Servo veto:** arm64 ve Windows'ta OS sandbox yok, `-M -S` anında panikler; `article` headed **376,06 MiB**, sandbox'lı CEF 1 sekmeden +%52,6 ağır. Verso **NO-GO**.
- Blitz yalnız statik okuyucu adayı; saf Rust + GPUI okuyucu 12 makale **31,92 MiB** → sekme başına **~0,09 MiB**.
- 20 karma sekme: Servo+Chrome 939,23 MiB (−%8,56, **kesin ret**) · okuyucu+Chrome 609,85 MiB (+%29,51) · okuyucu-only 31,92 vs 607,84 (+%94,75).
**Karar:** Servo + Chromium elendi; **GPUI Statik Okuyucu + ihtiyaçta CEF/Chromium** doğrulandı, E3 + K2 ile %50 hedefinin mühendislik yolu kanıtlandı. [[Phase 0.1 Modular Core]] · [[Results]]
