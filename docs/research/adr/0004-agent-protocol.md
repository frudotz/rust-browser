# ADR 0004 · Ajan sözleşmesi

**proposed** · 13.12.2026 · [Dayanak](../07-agent-api-and-parsing.md)

## Bağlam
İstemci bağımlılığı ve sınırsız tarayıcı kontrolü riski.

## Öneri
MCP stdio, CLI ve SDK aynı tipli çekirdek. Anafor opsiyonel. Ref ve cursor sürümlü.

## Alternatif ve sonuç
CDP genel API yapılmaz. Playwright köprüsü ayrı test ister, bazı araçlar desteklenmeyecek.

## Yeniden değerlendirme
Gerçek istemci çağrısı, cancellation ve stale ref testleri. Uyumsuz metot açık hata.
