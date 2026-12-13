# Phase 0.1 Yeniden Üretim Protokolü ve Ham Veri Dizini

13 Aralık 2026 · Apple M6, macOS 27.2.1 (`26B131`), arm64, 32 GiB RAM, 12 CPU çekirdeği, Mach timebase `125/3`. [Bağımsız inceleme](../../docs/research/phase01-independent-review.md) · [Phase 0 protokolü](../../docs/research/09-benchmark-methodology.md) · [Renderer & Yaşam Döngüsü raporu](../../docs/research/phase01-renderer-and-lifecycle.md) · [Motor & GPUI+CEF raporu](../../docs/research/phase01-engines-and-gpui-cef.md).

## Doğrulanan İkililer ve Hash'ler
- **Google Chrome:** `/Applications/Google Chrome.app` `158.0.8127.108` (arm64).
- **CEF Stable:** `158.0.7+g8900448+chromium-158.0.8127.108` (`cef_binary_158.0.7+g8900448+chromium-158.0.8127.108_macosarm64_minimal.tar.bz2`, SHA1 `065a3f6ef3b792f634a000043e66904435a40b9f`). Chrome ile birebir aynı Chromium sürümü.
- **Rust (geçici izole toolchain):** `rustc 1.100.1 (20ddd0171 2026-11-25)` (SHA256 `48a4996564c1abca4cc127fb6c4a074fa3f30a5a4e28541352410507dd994201`), `rust-std` (`8095a1b29a4ea8cc9233515a47aacc7708c2ff79a5b9b914242ce4dff1627b84`), `cargo 1.100.1` (`cac3f5071773bce2...`). Sistem toolchain'i değiştirilmedi; tüm geçici derlemeler `/private/tmp/rb-p01-work` içinde yürütüldü.
- **GPUI:** `gpui 0.3.0` + `gpui_platform 0.3.0` (`features = ["font-kit", "runtime_shaders"]`, Apple CommandLineTools ile tam Xcode olmadan derlendi).
- **Servo:** `v0.9.0-d3c09dcb1` (`servo-aarch64-apple-darwin.dmg`, SHA256 `dfcbac70eefecbf7...`, yalnızca yerel `127.0.0.1` fixture'larında çalıştırıldı).

## Yeniden Üretim Komutları ve Ham Çıktılar

```sh
# WP2: Headless ve Headed Chromium 158 renderer bellek profili
node benchmarks/phase01/profile_renderers.mjs benchmarks/phase01/renderer_profile_headless.json
HEADED=1 node benchmarks/phase01/profile_renderers.mjs benchmarks/phase01/renderer_profile_headed.json

# WP3: 5 tekrarlı yaşam döngüsü ve discard laboratuvarı + 8 saat tahmin simülatörü
REPS=5 node benchmarks/phase01/lifecycle_lab.mjs benchmarks/phase01/lifecycle_results.json
python3 benchmarks/phase01/predictive_sim.py

# WP1: 120 sn/kol debugger'sız uzun bekleme gözlemi
DWELL_SEC=120 node benchmarks/phase01/sustained_dwell.mjs benchmarks/phase01/sustained_dwell.json

# WP4a: GPUI 0.3.0 yerel kabuk derlemesi (izole Rust 1.100.1 ile)
PATH="/private/tmp/rb-p01-work/rust-sysroot/bin:$PATH" \
  CARGO_HOME=/private/tmp/rb-p01-work/cargo-home \
  CARGO_TARGET_DIR=/private/tmp/rb-p01-work/target \
  cargo build --release --manifest-path poc/gpui-cef/Cargo.toml

# WP4b: CEF 158.0.7 Alloy macOS .app paketi ve 1-20 sekme ölçümü
python3 poc/gpui-cef/cef_host/build_and_bench.py

# WP5a & WP5b: Servo v0.9.0 ve tek vs çift motor eşzamanlı ölçümü
python3 benchmarks/phase01/servo_bench.py
python3 benchmarks/phase01/dual_engine_bench.py
```

|İş Paketi|Betik / Kaynak|Ham Çıktı|Tekrar / Kapsam|
|---|---|---|---|
|Fixture Sunucusu|[webapp_server.py](webapp_server.py)|—|5 arketip (`minimal` 271 B, `article`, `spa`, `editor`, `canvas`), `Origin-Agent-Cluster: ?1`, `no-store`|
|WP2 Renderer Profili|[profile_renderers.mjs](profile_renderers.mjs)|[renderer_profile_headless.json](renderer_profile_headless.json), [renderer_profile_headed.json](renderer_profile_headed.json)|20 ayrı köken (20/20 PID), `proc_pid_rusage` + `/usr/bin/footprint -j` + `memory-infra`|
|WP3 Yaşam Döngüsü|[lifecycle_lab.mjs](lifecycle_lab.mjs)|[lifecycle_results.json](lifecycle_results.json)|`n=5` tekrar, headed Chrome 158: `E1`, `E2`, `E3`, `K1a`, `K1b`, `K2`|
|WP1 Uzun Bekleme|[sustained_dwell.mjs](sustained_dwell.mjs)|[sustained_dwell.json](sustained_dwell.json)|`n=1`, 120 sn/kol, 1 Hz|
|WP3 Tahmin Simülatörü|[predictive_sim.py](predictive_sim.py)|[predictive_sim.json](predictive_sim.json)|8 saat sentetik iş günü, 5 tohum, 20/50/100 sekme|
|WP4a GPUI Kabuk|[poc/gpui-cef/src/main.rs](../../poc/gpui-cef/src/main.rs)|[gpui_shell_results.json](gpui_shell_results.json)|`n=5` tekrar, 1280×800 Metal pencere (`sample.py` + `footprint -j` inline Python sarmalayıcıyla)|
|WP4b CEF 158 Alloy|[poc/gpui-cef/cef_host/build_and_bench.py](../../poc/gpui-cef/cef_host/build_and_bench.py)|[cef158_alloy_results.json](cef158_alloy_results.json)|`n=3` tekrar, `no_sandbox=0`, 1/5/10/20 sekme (20→19 kapatmada iade gözlenmedi)|
|WP5a Servo v0.9.0|[servo_bench.py](servo_bench.py)|[servo_results.json](servo_results.json)|`n=3` tekrar, `-M -S` panik + 5 arketip + WebDriver uyumluluk|
|WP5b Tek vs Çift Motor|[dual_engine_bench.py](dual_engine_bench.py)|[dual_engine_results.json](dual_engine_results.json)|`n=3` eşzamanlı ölçüm: Chrome 20 vs GPUI Minimal Okuyucu 12 + Chrome 8 vs Servo 1 + Chrome 8|

## Bilinen Sınırlamalar ve Düzeltilecek Noktalar (Phase 0.2)
1. `profile_renderers.mjs` içindeki `Tracing.start`, Chromium `TracingService` (`~177 MiB`) sürecini açar; toplam kıyaslamalarda kullanılmaz.
2. `sustained_dwell.mjs` tek tekrarlıdır, CLI `t=0` yükleme farkı içerir ve kapanan PID'ler yüzünden CPU deltası geçersizdir.
3. `lifecycle_lab.mjs` K1 gecikmesi (`p50=2.806 ms`, 25 gözlem `p95=3.145,5 ms`) MV3 yoklama + koşullu `reload` + odak dışı etkileri taşır; K2 sır dışlama ve sürüm bağlama BLOCKER'dır.
4. `cef158_alloy_results.json` 20→19 kapatma kolunda `22 → 22` renderer kalmıştır; `on_before_close` doğrulamalı tek-süreç GPUI+CEF ve Windows x64 testleri Phase 0.2'de tamamlanacaktır.
5. `servo_bench.py` ve `dual_engine_bench.py` içindeki genel `pkill -9 -f servoshell` temizliği Phase 0.2'de yalnızca başlatılan çocuk PID'lerle sınırlandırılacaktır.
