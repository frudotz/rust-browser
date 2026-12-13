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
- Kaynak ve devam — [[Providers]] · [[Consumption]] · [[Checkpoints]]

Sıradaki iş F01 ve F04 için ortam ve lisans kanıtının tamamlanması. [Öncelikler](../../docs/research/performance-backlog.md). Teknik tekil kaynak docs/research, deney verisi benchmarks ve poc, yürütme durumu bu kasa. Kasa dışı göreli bağlantılar için repository kökü erişilebilir olmalı. Topluluk eklentisi gerekmez.
