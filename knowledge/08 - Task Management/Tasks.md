# Agent Task Allocation Matrix
Tüm görevlerde sağlayıcı Codex, maliyet tahmini S ≤10, M ≤30, L >30 dk eşdeğer yerel inceleme bütçesi. Süre taahhüdü yok. Kod ve araştırma dosya sahipliği ayrı. Son sütun kabul kanıtı ve inceleyen rol.
 
ID | Amaç · girdi ve bağımlılık | Sorumlu | Bütçe | Durum | Çıktı · kabul · kontrol
---|---|---|---|---|---
ENV|ek ve ortamı karşılaştır|lead|S|DONE|SHA, dal, sistem kaydı · lead
ENG|ENV §5/7 motor ve lisans|eng|L|IN_PROGRESS|03/04/06 kaynak, eksik kanıt listesi · reviewer
API|ENV §7/8/10 ajan, ağ, tehdit|api|L|IN_PROGRESS|02/07/08 P0/4/5/6 negatif test · reviewer
UX|ENV §9 tasarım|ux|M|IN_PROGRESS|11 ve beş görünüm, kontrast · lead
LAB|ENV §10 ölçüm|lead|L|IN_PROGRESS|09/10 P7 ham örnek, en az beş tekrar · reviewer
PERF|LAB ve ek hedefler|lead|L|READY|17 deney, maliyet, risk ve sıra · reviewer
ARCH|ENG/API ve brief|lead|L|READY|A–F hassasiyet, ADR ve dağıtım · reviewer
REVIEW|ARCH PERF ENG API UX|bağımsız Codex|M|BACKLOG|itiraz ve yeniden üretim · lead
REPORT|REVIEW çıktıları|lead|M|BACKLOG|özet, bağlantı ve karar kontrolü · lead
