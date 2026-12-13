---
id: p0-home
title: "Phase 0 • Araştırma paneli"
type: execution
status: recorded
owner: lead
provider: Codex
model: gpt-6.3-astra
created: 2026-12-13
updated: 2026-12-13
confidence: scoped
evidence: "See linked records"
related: ["[[Tasks]]"]
tags: [phase0]
---
# Phase 0 • Araştırma paneli
[[Tasks]] · [[Checkpoints]]
```mermaid
graph LR
 ENV --> ENG & API & UX & LAB
 ENG & API --> ARCH
 LAB --> PERF
 ARCH & PERF & UX --> REVIEW --> REPORT
```

**Araştırma teslim edildi, fizibilite kapıları açık.** [Yönetici özeti](../../docs/research/00-executive-summary.md) · [[Vision]] · [[Tasks]] · [[Orchestration]] · [[Review]]

- Adaylar ve kanıtlar — [[Engines]] · [[Rust]] · [[Agent]] · [[Upstream]] · [[Sources]]
- Karar ve risk — [[Architecture]] · [[ADR]] · [[Decisions]] · [[Questions]] · [[Security]] · [[Threats]]
- Deney — [[Efficiency]] · [[Debloat vs Rebuild]] · [[Results]] · [[Design]]
- Phase 0.1 — [[Phase 0.1 Renderer and Lifecycle]] · [[Phase 0.1 Engines and GPUI CEF]] · [[Phase 0.1 Modular Core]]
- Kaynak ve devam — [[Providers]] · [[Consumption]] · [[Checkpoints]]

**Phase 0.2 çıkış kapıları kapanmadan Phase 1 üretim kodu başlamaz:** Windows CEF sandbox, reklam filtresi A/B, restore p95 ≤500 ms, sıcak havuz doğrulaması ([inceleme](../../docs/research/phase01-independent-review.md)). Sıradaki iş F01 ve F04 için ortam ve lisans kanıtının tamamlanması. [Öncelikler](../../docs/research/performance-backlog.md). Teknik tekil kaynak docs/research, deney verisi benchmarks ve poc, yürütme durumu bu kasa. Kasa dışı göreli bağlantılar için repository kökü erişilebilir olmalı. Topluluk eklentisi gerekmez.
