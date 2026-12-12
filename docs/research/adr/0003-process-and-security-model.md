# ADR 0003 · Süreç ve yetki

**proposed** · 13.12.2026 · [Dayanak](../08-threat-model.md)

## Bağlam
Bir istemci veya renderer diğer profili okuyamamalı.

## Öneri
Broker izin otoritesi, tek sahipli kira, ayrı profil ve süreç, pipe, sandbox ve site isolation zorunlu.

## Alternatif ve sonuç
Ortak profil ve genel CDP portu reddedilir. Süreç başına ek bellek kabul edilir.

## Yeniden değerlendirme
Cross-session, iptal, onay kapsamı, alt kaynak trafiği ve helper yetkileri kanıtlanana dek ağ kapalı.
