# ADR 0002 · Native yüzey

**proposed** · 13.12.2026 · [Dayanak](../11-ui-ux-and-design-system.md)

## Bağlam
OSR ek kopya ve erişilebilirlik maliyeti taşıyabilir.

## Öneri
GPUI ile native child ilk deney, tokenlar bağımsız. Web yüzeyi üzerinde overlay gerektirmeyen panel yerleşimi.

## Alternatif ve sonuç
OSR ve Iced ikinci deney, sistem WebView yedek. Overlay ve clipping sınırlanabilir.

## Yeniden değerlendirme
IME, AX, Retina, DPI, video ve resize iki OS. Başarısızlıkta toolkit seçimini geri aç.
