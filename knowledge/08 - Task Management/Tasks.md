---
id: p0-tasks
title: "Agent Task Allocation Matrix"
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
# Agent Task Allocation Matrix
Tüm görevlerde sağlayıcı Codex, maliyet tahmini S ≤10, M ≤30, L >30 dk eşdeğer yerel inceleme bütçesi. Süre taahhüdü yok. Kod ve araştırma dosya sahipliği ayrı. Son sütun kabul kanıtı ve inceleyen rol.

ID | Amaç · girdi ve bağımlılık | Sorumlu | Bütçe | Durum | Çıktı · kabul · kontrol
---|---|---|---|---|---
ENV|ek ve ortamı karşılaştır|lead|S|DONE|SHA, dal, sistem kaydı · lead
ENG|ENV §5/7 motor ve lisans|eng|L|DONE|03/04/06 kaynak, eksik kanıt listesi · reviewer
API|ENV §7/8/10 ajan, ağ, tehdit|api|L|DONE|02/07/08 P0/4/5/6 negatif test · reviewer
UX|ENV §9 tasarım|ux|M|DONE|11 ve beş görünüm, kontrast · lead
LAB|ENV §10 ölçüm|lead|L|DONE|09/10 P7 ham örnek, en az beş tekrar · reviewer
PERF|LAB ve ek hedefler|lead|L|DONE|17 deney, maliyet, risk ve sıra · reviewer
ARCH|ENG/API ve brief|lead|L|DONE|A–F hassasiyet, ADR ve dağıtım · reviewer
REVIEW|ARCH PERF ENG API UX|bağımsız Codex|M|DONE|itiraz ve yeniden üretim · lead
REPORT|REVIEW çıktıları|lead|M|DONE|özet, bağlantı ve karar kontrolü · lead

DONE araştırma çıktısının teslimini belirtir. Engelli deneyler aşağıda. Gelecek deneylerin girdisi, sahibi, kabulü, risk ve maliyeti [geliştirme](../../docs/research/backlog.md) ile [performans](../../docs/research/performance-backlog.md) tablolarında. Teknik işlerde sağlayıcı mevcut Codex + deterministik yerel ölçüm. İlgili rol sahibi kanıtı ham log ve testle sunar, bağımsız inceleme kritiklerde zorunlu.

ID|Kapsam|Rol|Bütçe|Durum|Kanıt ve kontrol
---|---|---|---|---|---
F01|CEF / köken ve araç zinciri|motor|L|BLOCKED|iki platform P1 · güvenlik
F02|UI / F01|UI|L|BLOCKED|P2 · QA
F03|Servo / sandbox|motor|L|BLOCKED|P3 izole fixture · güvenlik
F04|geniş laboratuvar / cihazlar|QA|L|BLOCKED|altı referans ve işlev eşliği · reviewer
