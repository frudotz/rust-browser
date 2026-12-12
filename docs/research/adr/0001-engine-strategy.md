# ADR 0001 · Motor ve teslim sırası

**proposed** · 13.12.2026 · [Dayanak](../05-architecture-options.md)

## Bağlam
Tam web dinamik yürütme gerektiriyor. İki çalışma zamanı atıl maliyet ve yama yükü getiriyor.

## Öneri
E ile başla. Statik görevde kısıtlı fetch, diğer izinli işte F1. A ve F2 masaüstü yarışında.

## Alternatif ve sonuç
B ve D sandbox engeli, C bakım yükü nedeniyle bekler. F2 farklı platform davranışı doğurur.

## Yeniden değerlendirme
Aynı görevde doğruluk, tüm süreç ağacı ve yama provası. Egress kanıtı yoksa dış web açılmaz.
