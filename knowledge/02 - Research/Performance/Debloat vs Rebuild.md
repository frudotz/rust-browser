---
id: p0-debloat-vs-rebuild
title: "Debloat vs Rebuild"
type: research
status: reviewed
owner: lead
provider: EVREN
model: evren/deepseek-v4.1-flash
created: 2026-12-13
updated: 2026-12-13
confidence: scoped
evidence: "benchmarks/challenge/results.md"
related: ["[[Home]]", "[[Efficiency]]"]
tags: [phase0, performance]
---
# Debloat vs Rebuild

[[Home]] · [[Efficiency]] · [[Results]]

[Mimari karar ve kaynaklar](../../../docs/research/debloat-vs-rebuild.md) · [Deney sonuçları](../../../benchmarks/challenge/results.md) · [Ham veriyi yeniden hesaplama](../../../benchmarks/challenge/README.md)

## Karar
Günlük %50 ve ileri %70 hedeflerinin %80 eşikleri sırasıyla %40 ve %56 net RAM tasarrufudur. Kısa Chrome deneyleri bu eşiklere ulaşmadı. Güvenlik ve işlev kaybı içeren sonuçlar kabul edilmez. Rust kabuğunu yalnız bellek için kurma. Bağımsız izin ve ajan hizmetini doğrula. İkinci tarayıcıyı ihtiyaç anında başlatmayı dene.

## Açık kontroller
[[Efficiency]] protokolüyle uzun, görünür ve aynı filtreli web izi, beş başarılı Brave profili, gerçek discard ve GPUI + CEF marjı açık. Ön çalışma 17316de sayısal hipotezleri nihai kanıt sayılmıyor. [[Decisions]] · [[Providers]]
