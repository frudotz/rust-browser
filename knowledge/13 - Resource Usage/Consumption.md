---
id: p0-consumption
title: "Resource Consumption Report"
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
# Resource Consumption Report
13 Aralık TSİ · [Ortam](../../benchmarks/environment.txt). İlk inceleme 01.53, Chrome ana koşu yaklaşık 01.55–02.02. Yerel 32 GiB, 12 mantıksal CPU. pressure sorgusu en düşük %28. Load başlangıç 1,72, seri testlerin sonunda 8,67. Termal telemetri alınamadı. Ağır derleme yok. Benchmark alanı yaklaşık 1,9 MiB, geçici tokenizer 11 MiB. Chrome geçici profil peak disk bilinmiyor. Enerji, tüm ajanların CPU süresi ve tepe RAM'i yok.

|Paket|Yerel kanıt|Tekrar ve eksik|
|---|---|---|
|LAB Chrome|[Süreçler](../../benchmarks/summary.csv), 270 basamak|45 profil, 5 tekrar/hücre. Gerçek peak yok. 40 basamakta PID kaybı|
|LAB P7|4,61 sn wall, 3,65 user ve 1,49 system, [işçi RSS](../../benchmarks/raw/queue.jsonl)|Bir modül adı hatası sonrası 20/20|
|API|[Ölçüm](../../poc/api/raw.json) p50/p95|Dört deney beşer tekrar, review sonrası yenilendi|
|ENG / UX / REVIEW|[[Upstream]], [[Design]], [[Review]] teslim edildi|Model bazında CPU, süre, retry bilinmiyor|

## Token Efficiency Report
İş paketleri aynı Codex oturum ailesinde yürütüldü. Sağlayıcı giriş, çıkış, cache, kalan kota, görev bazlı fiyat ve model başarı oranı UNKNOWN. Ücretli API başlatılmadı. Bir fiyat/kalite sıralaması çıkarılamaz. Kaynak taramasında dosya ve sembol seçimi, yerel hesapta Python/Node, kritik sentezde ayrı reviewer uygun iş bölümü sağladı. [P6b](../../poc/api/tokens.json) sentetik tarayıcı akışını ölçer. Bu araştırmanın sağlayıcı token tüketimini ölçmez. [[Providers]]

## Phase 0.1 · Benchmark ve araç zinciri
Araç zinciri: Rust `1.100.1`, GPUI `0.3.0`, CEF `158.0.7+g8900448+chromium-158.0.8127.108`, Chrome `158.0.8127.108`, Servo `v0.9.0-d3c09dcb1`; Apple M6 / macOS 27.2.1 arm64. Tüm Phase 0.1 verisi [benchmarks/phase01](../../benchmarks/phase01/README.md) altında, yeniden üretilebilir.

|Paket|Yerel kanıt|Tekrar ve eksik|
|---|---|---|
|WP1–WP3 yaşam döngüsü|[lifecycle_results.json](../../benchmarks/phase01/lifecycle_results.json), [sustained_dwell.json](../../benchmarks/phase01/sustained_dwell.json)|5 tekrar/hücre; CDP purge Class E'de geçersiz|
|WP4 GPUI/CEF|[gpui_shell_results.json](../../benchmarks/phase01/gpui_shell_results.json), [cef158_alloy_results.json](../../benchmarks/phase01/cef158_alloy_results.json)|Tek makine; Windows CEF sandbox NOT RUN|
|WP5 Servo/çift motor|[servo_results.json](../../benchmarks/phase01/servo_results.json), [dual_engine_results.json](../../benchmarks/phase01/dual_engine_results.json)|Servo arm64 sandbox yok; 20 karma sekme|

Sağlayıcı bazında Phase 0.1 token tüketimi, ücret ve kalan kota **UNKNOWN**; yerel CPU/RAM ölçümleri benchmark dosyalarında. [[Providers]] · [[Phase 0.1 Renderer and Lifecycle]] · [[Phase 0.1 Engines and GPUI CEF]] · [[Phase 0.1 Modular Core]]
