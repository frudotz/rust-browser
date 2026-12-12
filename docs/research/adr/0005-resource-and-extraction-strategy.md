# ADR 0005 · Kaynak ve çıkarım

**proposed** · 13.12.2026 · [Dayanak](../resource-efficiency.md)

## Bağlam
Deneyde kapatılan her belgede geçici durum kayboldu. Sayfalama boyutu artırabiliyor.

## Öneri
Önce talep üzerine başlatma ve bütçeli kuyruk. Belge sürümüne bağlı delta, geri dönüş için tam kaynak.

## Alternatif ve sonuç
Otomatik discard ve çapraz profil cache reddedilir. Cold start ve bellek rezervi maliyeti ölçülür.

## Yeniden değerlendirme
Kritik alan kaybı sıfır, protokol dahil net maliyet ve eşlenmiş RAM. Başarısızsa tam yanıt ve tek motor.
