# Phase 0.2 Yeniden Üretim Protokolü ve Ham Veri Dizini

13 Aralık 2026 · **Apple M6, macOS 27.2.1 (`26B131`), arm64, 32 GiB RAM**, 12 CPU çekirdeği, Mach timebase `125/3`.
Raporlar: [Bağımsız İnceleme (Codex)](../../docs/research/phase02-independent-review.md) · [CEF & GPUI+CEF Bütünleşmesi](../../docs/research/phase02-cef-and-gpui-integration.md) · [Blitz & Adaptif Benchmarklar](../../docs/research/phase02-adaptive-and-benchmarks.md) · [Blitz Kaynak İncelemesi (Codex)](../../docs/research/phase02-doc-engine-audit.md) · [Nihai Karar Matrisi](../../docs/research/phase02-final-decisions.md).

## Proje İçi Kalıcı Önbellek (`.cache/`, `.gitignore` ile hariç)

Tekrarlı araç zinciri ve ikili indirmelerini önlemek için tüm büyük araçlar proje kökündeki `.cache/` altında doğrulandı (GitHub'a pushlanmaz). Temiz bir kopyada çalıştırmadan önce aşağıdaki üç bileşen `.cache/` altına hazırlanmalıdır:
- **Rust toolchain:** `.cache/rust-sysroot/` — `rustc 1.100.1 (20ddd0171 2026-11-25)` (SHA256 `48a4996564c1abca4cc127fb6c4a074fa3f30a5a4e28541352410507dd994201`), `rust-std` (`8095a1b29a4ea8cc9233515a47aacc7708c2ff79a5b9b914242ce4dff1627b84`), `cargo 1.100.1`.
- **Cargo önbelleği ve hedefleri:** `.cache/cargo-home/`, `.cache/target/`.
- **CEF Stable arm64 minimal:** `.cache/cef-158.0.7/` — `cef_binary_158.0.7+g8900448+chromium-158.0.8127.108_macosarm64_minimal.tar.bz2` (SHA1 `065a3f6ef3b792f634a000043e66904435a40b9f`).
- **Derlenmiş macOS test paketleri:** `.cache/CefOpt.app`, `.cache/GpuiCefHost.app`.
- **Referans tarayıcı:** `/Applications/Google Chrome.app` `158.0.8127.108` (arm64).
- **Önceki faz veri bağımlılığı:** `adaptive_and_ci.py` içindeki Bootstrap %95 GA tablosu, Faz 0.1'de üretilen [benchmarks/phase01/lifecycle_results.json](../phase01/lifecycle_results.json) dosyasını da okur.
- **Kilitli Rust bağımlılıkları:** [poc/phase02/gpui_cef_host/Cargo.lock](../../poc/phase02/gpui_cef_host/Cargo.lock) (`gpui 0.3.0`), [poc/phase02/blitz_doc_engine/Cargo.lock](../../poc/phase02/blitz_doc_engine/Cargo.lock) (`blitz-* =0.3.0-beta.7`, `anyrender 0.16.0`, `anyrender_tiny_skia 0.2.0`, `anyrender_vello_cpu 0.20.0`).

## Yeniden Üretim Komutları

```sh
# Ortak kalıcı Rust/Cargo ortamı
export PATH="$PWD/.cache/rust-sysroot/bin:$PATH"
export CARGO_HOME="$PWD/.cache/cargo-home"
export CARGO_TARGET_DIR="$PWD/.cache/target"

# WP-A: CEF 158.0.7 naive/detached, 3 döngülü Hot-Pool, Seatbelt & TLS negatif testleri
# NOT: `cef_hidden_alive_20` kolu (20 sekmede [v setHidden:YES] + was_hidden(1), n=3)
# bench_cef_opt.py çalıştırıldıktan sonra `--mode=hidden_alive` bayrağıyla ek olarak koşulup
# `cef_opt_results.json` içine kaydedilmiştir; betiği doğrudan yeniden çalıştırmak o alanı sıfırlar.
python3 poc/phase02/cef_opt/bench_cef_opt.py

# WP-A2: Tek yerel host süreçli GPUI 0.3.0 + Çok süreçli Sandboxed CEF 158.0.7 bütünleşmesi
python3 poc/phase02/gpui_cef_host/build_and_bench.py

# WP-B: Gerçek Blitz 0.3.0-beta.7 (tiny-skia & vello_cpu) vs Headed Chrome 158 zengin belge benchmarkı
cargo build --release --manifest-path poc/phase02/blitz_doc_engine/Cargo.toml
python3 benchmarks/phase02/bench_blitz_vs_chrome.py

# WP-D Güvenlik: S1 K2 PoC + S2 E3 Site Isolation & çökme etki alanı
node benchmarks/phase02/security_gates.mjs

# WP-D UX & Reklam: U1 Geri yükleme gecikmesi (3 ağ rejimi) + U2 DNR Reklam Engelleme A/B
node benchmarks/phase02/restore_and_adblock.mjs

# WP-C & İstatistik: Tier 2 soğuk başlatma + Eşzamanlı Karma 20 sekme + 10.000 Bootstrap %95 GA (ortalama)
# (benchmarks/phase01/lifecycle_results.json gerektirir)
python3 benchmarks/phase02/adaptive_and_ci.py

# Sözleşme, link ve kasa doğrulaması
python3 benchmarks/check.py
```

## Ham Çıktı ve Kod Envanteri

|İş Paketi|Kaynak / Betik|Ham Çıktı|Tekrar ve Kapsam|
|---|---|---|---|
|WP-A CEF Opt & Güvenlik|[bench_cef_opt.py](../../poc/phase02/cef_opt/bench_cef_opt.py), [main.mm](../../poc/phase02/cef_opt/main.mm), [helper.mm](../../poc/phase02/cef_opt/helper.mm)|[cef_opt_results.json](cef_opt_results.json), [cef_seatbelt_negative.log](cef_seatbelt_negative.log) (`42.146 B`)|`n=3` (Naive/Hidden-Alive/Detached/Chrome), `n=1 × 3 döngü` (Hot-Pool `keep=1/3/5`), Seatbelt + TLS `-202`|
|WP-A2 Tek-Host GPUI+CEF|[build_and_bench.py](../../poc/phase02/gpui_cef_host/build_and_bench.py), [main.rs](../../poc/phase02/gpui_cef_host/src/main.rs), [cef_bridge.mm](../../poc/phase02/gpui_cef_host/cef_bridge.mm)|[gpui_cef_integrated_results.json](gpui_cef_integrated_results.json)|`n=3`, 1/3/5 canlı ve 3 ayrı 10→1 tahliye koşusu; `--seatbelt-client` `747/747` (CEF+GPUI toplam)|
|WP-B Blitz Doküman Motoru|[main.rs](../../poc/phase02/blitz_doc_engine/src/main.rs), [bench_blitz_vs_chrome.py](bench_blitz_vs_chrome.py)|[blitz_doc_engine_results.json](blitz_doc_engine_results.json)|`n=3` blok koşu, 1/12/20 zengin belge (`268,5 KiB`), `tiny-skia` vs `vello_cpu` vs Chrome 158 (not: JSON'daki özet tasarruf alanları `tiny-skia`'dan türetilir)|
|WP-D Güvenlik Kapıları|[security_gates.mjs](security_gates.mjs)|[security_gates_results.json](security_gates_results.json)|S1 K2 PoC (`BLOCKER — B2` açık) + S2 E3 (`n=1`/kol, `BLOCKER — B3` açık)|
|WP-D UX & Reklam Engelleme|[restore_and_adblock.mjs](restore_and_adblock.mjs)|[restore_adblock_results.json](restore_adblock_results.json)|U1 (`n=15` = `3×5`/rejim) + U2 DNR A/B (`n=5`, `3 AB / 2 BA`, 10 `*.localhost` haber sekmesi)|
|WP-C Adaptif & Bootstrap CI|[adaptive_and_ci.py](adaptive_and_ci.py)|[adaptive_and_ci_results.json](adaptive_and_ci_results.json)|Tier 2 soğuk başlatma (`n=5`), karma 20 sekme (`n=5`, `3 AB / 2 BA`), `10.000` Bootstrap **ortalama** %95 GA (tohum `2026`)|

## Bilinen Sınırlar ve Açık BLOCKER'lar ([Bağımsız İnceleme](../../docs/research/phase02-independent-review.md))
1. **Windows x64 BLOCKED:** Çalışma makinesi yalnızca macOS arm64; Windows CEF sandbox / Job Objects test edilmedi.
2. **B1–B4 Üretim BLOCKER'ları Açık:** Daemon/IPC/ayrıştırıcı izolasyonu (B1), K2 `setAAD`/izin-öncesi aktarım/TTL boşlukları (B2 — K2 kapalı kalır), E3 aynı-site çoklu köken OAC/COOP + blast-radius (B3 — varsayılan dışı) ve Blitz belge başına OS sandbox + paketli font + SVGZ/DTD reddi (B4).
3. **CEF Yeniden Üretim & İmza:** `cef_hidden_alive_20` kolu `bench_cef_opt.py` ana akışına dahil değildir; test paketlerinde `--use-mock-keychain` kullanılmıştır; `keep=1/3/5` 3 döngüde `+1,4` ile `+8,1 MiB` artış gözlendiğinden 8 saatlik soak testi gereklidir.
4. **Günlük %50 RAM Kabul Koşulu:** `resource-efficiency.md` şartnamesindeki ağırlıklı uzun iz + sıfır kritik kayıp + `%95 GA alt sınırı ≥ %50` koşulu henüz birleşik günlük izde doğrulanmamıştır.
