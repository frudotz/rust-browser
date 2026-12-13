# ADR-0006 · Çift-Sınırlı Foundation ve Lisans Mimarisi

- **Durum:** Kabul Edildi (Stage C kapsamı hemen yürürlükte; kamu dağıtım lisansı ve opsiyonel GPL-3.0 masaüstü dalı kullanıcı onayına bağlı)
- **Tarih:** 2026-12-13
- **Dayanaklar:** [open-source-harvest.md](../research/open-source-harvest.md), [orbit-stanene-comparison.md](../research/orbit-stanene-comparison.md), [license-architecture.md](../research/license-architecture.md), [foundation-decision.md](../research/foundation-decision.md)

## Bağlam
Faz 0.3 açık kaynak hasadında `emilnator/orbit` (`5e0e2dd`) ve çatalı `comonadhq/stanene` (`a57ba17`) depolarının `GPL-3.0-only`, macOS-only ve Alloy eklenti köprüsü güvenlik açıklarına sahip olduğu; `bokuweb/gpui-cef` (`6b6a1d0`) crate'inin ise `MIT OR Apache-2.0` altında yalın bir GPUI+CEF gömme katmanı sunduğu doğrulandı.

## Karar
1. **Sınır A (Stage C — Hemen):** Çekirdek Rust çalışma alanı (`rb-core`, `rb-governor`, `rb-parser-worker`, `rb-cdp`, `rb-mcp-server`, `rb-cli`, `rb-agent-daemon`) %100 özgün Rust kodu ve yalnızca izinli / dosya düzeyinde `MPL-2.0` bağımlılıklarla geliştirilir; hedef lisans `MIT OR Apache-2.0` olarak planlanır, sıfır GPL/AGPL bağımlılığı `deny.toml` ile korunur.
2. **Sınır B (Stage D — Masaüstü Kabuğu):** Birincil yol `bokuweb/gpui-cef` (`MIT OR Apache-2.0`) tabanını `cef 158+` ve CEF Chrome Style prototipiyle genişletmektir. Zed GPUI (`Apache-2.0`) kullanıldığında `ztracing` (GPL-3.0) temiz no-op stub ile derleme grafiğinden çıkarılır.
3. **GPL-3.0 Geri Dönüş Sınırı:** İleride Orbit/Stanene kaynak kodunun doğrudan alınması tercih edilirse, o masaüstü dağıtımı bütünüyle `GPL-3.0-only` altında ayrı paketlenir ve Sınır A (`rb-agent-daemon`) ile yalnızca belgelenmiş süreç-dışı IPC üzerinden konuşur; aynı ikiliye statik bağlanmaz.

## Sonuçlar
- Stage C bağımsız Agent Daemon + Resource Governor hiçbir lisans engeli veya GPL bulaşması olmadan derhal geliştirilebilir ve çapraz platform (macOS/Linux/Windows) çalışır.
- Tescilli FFmpeg H.264/AAC ve Widevine ikilileri kamu dağıtımı dışında bırakılır; stok CEF hızlı güvenlik güncellemeleri korunur.
