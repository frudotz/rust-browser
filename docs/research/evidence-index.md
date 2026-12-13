# Kanıt dizini
13 Aralık 2026 TSİ. VERIFIED kod, sürüm veya ortam gözlemi. MEASURED sınırlı deney. INFERRED mühendislik çıkarımı. HYPOTHESIS deney hedefi. NOT RUN çalıştırılmamış iş. Kapsam, bağlantı verilen kaynaklardaki sürümle sınırlı. Hareketli URL için tarih sürüm sabitlemesi yerine geçmez.

|Sorun|Birincil kayıt|Yorum ve kapı|
|---|---|---|
|Görev kapsamı|[Ana sözleşme](../../MASTER_BRIEF.md), [ürün ve ek hedefler](01-product-requirements.md)|[Kararlar](15-decision-and-open-questions.md)|
|Motor ve paket|[03 SHA ve crates](03-upstream-inventory.md), [06 sabit kaynaklar](06-engine-capability-matrix.md)|[04 dağıtım](04-license-and-supply-chain.md), [12 platform](12-platform-and-distribution.md)|
|Rakip ve istemci|[02 sürümler](02-landscape-and-competitors.md), [PoC](../../poc/api/README.md)|[07 API](07-agent-api-and-parsing.md), [08 STRIDE](08-threat-model.md)|
|Karar hesabı|[score.py](../../benchmarks/score.py)|[05 seçenekler](05-architecture-options.md), [bağımsız itiraz](independent-review.md)|
|Ölçüm|[Ortam](../../benchmarks/environment.txt), [ham veri](../../benchmarks/raw/), [özet](../../benchmarks/summary.csv)|[09 yöntem](09-benchmark-methodology.md), [10 sonuç](10-benchmark-results.md), [şartname](resource-efficiency.md)|
|Tasarım|[Kaynaklar](../../design/evidence.json), [kontrast](../../design/contrast.csv), [taslaklar](../../design/index.html)|[11 UX](11-ui-ux-and-design-system.md)|
|Sıralama|[13 plan](13-roadmap-and-costs.md), [14 riskler](14-risk-register.md)|[Backlog](backlog.md), [17 deney](performance-backlog.md)|
|Yürütme|[Dashboard](../../knowledge/00%20-%20Home/Home.md)|[Görevler](../../knowledge/08%20-%20Task%20Management/Tasks.md)|

## Phase 0 mimari itirazı · 13.12.2026
[Debloat ve yeniden inşa karar matrisi](debloat-vs-rebuild.md) · [Chrome 159, Brave ve Rust kontrol deneyleri](../../benchmarks/challenge/results.md) · [yöntem](../../benchmarks/challenge/README.md). Chrome 158 bulguları ayrı korunur.

## Phase 0.1 renderer, yaşam döngüsü, GPUI+CEF ve motor deneyleri · 13.12.2026
[Renderer profili ve yaşam döngüsü](phase01-renderer-and-lifecycle.md) · [GPUI+CEF, Servo ve çift motor maliyeti](phase01-engines-and-gpui-cef.md) · [Ortak modüler Rust çekirdek mimarisi](phase01-modular-core.md) · [Bağımsız mühendislik incelemesi (Codex)](phase01-independent-review.md) · [Phase 0.1 protokolü ve ham veriler](../../benchmarks/phase01/README.md).

## Phase 0.2 PoC doğrulamaları, bağımsız inceleme ve uzlaştırılmış kararlar · 13.12.2026
[Bağımsız mühendislik incelemesi (Codex)](phase02-independent-review.md) · [Blitz kaynak denetimi (Codex)](phase02-doc-engine-audit.md) · [CEF 158 optimizasyonu, güvenlik ve tek-host GPUI+CEF](phase02-cef-and-gpui-integration.md) · [Blitz, adaptif 3 katmanlı PoC, S1/S2/U1/U2 ve Bootstrap %95 GA](phase02-adaptive-and-benchmarks.md) · [Nihai GO / CONDITIONAL GO / NO-GO karar matrisi](phase02-final-decisions.md) · [Phase 0.2 protokolü ve ham veriler](../../benchmarks/phase02/README.md).
- **PoC kapıları (macOS arm64):** CEF GPU/Hot-Pool, tek-host GPUI+CEF, Blitz yerel belge, U1/U2 ve Bootstrap ortalama %95 GA doğrulandı.
- **Açık üretim kapıları:** B1 (daemon/IPC izolasyonu), B2 (K2 — kapalı kalır), B3 (E3 — varsayılan dışı), B4 (Blitz OS sandbox), günlük ağırlıklı %50 RAM kabulü ve Windows x64 (`BLOCKED`). Faz 1 çekirdek geliştirmeye kapsamı sınırlı GO önerildi; üretim geliştirme başlatılmadı.

## Phase 0.3 açık kaynak hasadı, Chrome Parity (CRI) ve mimari uzlaştırma · 13.12.2026
[Açık kaynak hasadı](open-source-harvest.md) · [Orbit vs Stanene karşılaştırması](orbit-stanene-comparison.md) · [Yeniden kullanım matrisi](source-reuse-matrix.md) · [Lisans mimarisi](license-architecture.md) · [Chrome Parity ve CRI](chrome-parity-requirements.md) · [Eklenti uyumluluğu ve güvenliği (Codex)](extension-compatibility-security.md) · [Upstream güvenlik güncelleme stratejisi](upstream-maintenance-strategy.md) · [Foundation kararı](foundation-decision.md) · [ADR-0006](../adr/0006-foundation-and-license-boundary.md) · [ADR-0007](../adr/0007-extension-runtime-security-policy.md) · [Provenance](../../SOURCE_PROVENANCE.md) · [Üçüncü taraf lisanslar](../../THIRD_PARTY_LICENSES.md) · [SBOM](sbom-phase03.json).
- **Stage B→C geçişi (PASS):** Orbit/Stanene (`GPL-3.0-only`) Alloy eklenti köprüsü güvenlik açıkları nedeniyle kopyalanmadı; Stage C bağımsız izinli Rust çekirdek + Agent Daemon (`rb-core..rb-agent-daemon`) ve B1 güvenlik doğrulaması için ayrı geliştirme dalında başlatılır.
