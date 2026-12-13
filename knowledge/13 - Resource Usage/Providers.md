---
id: p0-providers
title: "Provider Availability and Restrictions"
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
# Provider Availability and Restrictions
13.12.2026 · T3 orchestrator_capabilities ve yerel PATH. Katalog çalışabilir oturum, ücret veya quota garantisi vermez.

|Sağlayıcı|Durum ve karar|
|---|---|
|Codex|Etkin gpt-6.3-astra. Katalogda 6.2 sol/astra, 6.1 terra/sol, 6 astra/luna. CLI 0.177.3 MCP keşfi. Mevcut oturum ve native alt ajanlar kullanıldı.|
|Claude Code|Kullanıcı bildirimiyle haftalık limit dolu. Açık yeni izin gelene kadar CLI, child, dolaylı ve fallback kesinlikle yasak. Çağrılmadı.|
|Antigravity|T3 Gemini 4 neon/carbon/hydrogen ve orchestrator seçenekleri, ayrıca yasak model seçenekleri. CLI PATH'te yok. Kota ve otomatik seçim doğrulanmadı. Kullanılmadı.|
|Gemini CLI|PATH'te yok. Kurulum yapılmadı.|
|OpenCode / ACP|Katalogda child mümkün, free etiketli modeller dahil. Veri aktarımı ve gerçek kota belirsiz. Kullanılmadı.|
|Cursor, FX, Kiro, Muse, Pi|Katalogda child kapalı. Kullanılmadı.|

MCP araç kapsamı T3 orchestration, HTML, GitHub, uygulama bağlayıcıları ve yerel dosya/kabuk ile web araması. Araç tanımı kimlik doğrulamasını kanıtlamaz. Bağlı hesaplara veya gizli ayarlara bakılmadı. Sağlayıcı kalan limit, token ve ücret telemetrisi görünmedi. [[Orchestration]]

## 13.12.2026 · EVREN kullanıcı beyanı
Bakiye üzerinden günlük toplam **25.000.000 token**'a kadar açık izin. Hesap geneli LLM, OCR, embedding, rerank, Laya, Clef ve tüm modeller dahil. 03:00 TSİ sıfırlama; prefix-cache istem tokenı **%3** ağırlık; **500.000 TPM** burst; **32** eşzamanlı istek. Ücret/1M token model kartına göre girdi, cache, çıktı ve düşünme ayrı; hafta içi 09:00–18:00 TSİ **×2**. Kalan kota ve tutar bilinmiyor. Rol: T3 Gemini birincil, EVREN rutin, Codex kritik kontrol. Claude yasak.

## Phase 0.1 · Yönlendirme kararı
- **Antigravity / Gemini birincil:** araştırma ve sentez yükü.
- **Codex kritik inceleme:** bağımsız doğrulama, itiraz ve ölçüm kontrolü.
- **EVREN rutin kasa senkronu:** vault notları, bağlantı ve frontmatter bakımı.
- **Kullanılmayan:** Claude Code (haftalık limit dolu, yasak), Copilot, yerel modeller. Sağlayıcı bazında token/ücret telemetrisi hâlâ UNKNOWN. [[Consumption]]
