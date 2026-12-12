# Platform ve dağıtım planı
13 Aralık 2026 · INFERRED. [Arşiv boyutu ve platform engelleri](06-engine-capability-matrix.md), [tedarik kapısı](04-license-and-supply-chain.md).

|Sıra|Hedef|Dağıtım adayı|Kabul için kritik deney|
|---|---|---|---|
|1|macOS arm64|İmzalı .app ve ayrı framework/helper, DMG|Yerel makinede native child, Retina, VoiceOver, IME, hardened runtime, sandbox ve notarization|
|2|Windows x64|İmzalı exe + helper, kullanıcı bazlı kurulum|Aralıklı gerçek Windows cihazında bootstrap, Job, DPI, NVDA, WebView2 alternatifi ve imzalı güncelleme|
|3|Linux x64|Önce izole test paketi|Wayland/X11, portal, IME, AT-SPI, GPU, distro sandbox ve cgroup yetkileri|
|4|Linux arm64|Şimdilik dağıtım yok|Donanım ve hazır binary uygunluğu ayrı. Pi CI sunucusu sayılmaz|

İlk sıra yerel tekrar maliyeti ve mevcut Chrome kanıtından gelir. İkinci platformdaki sandbox deneyi masaüstü tasarımının dondurulmasından önce zorunlu. [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution), [Windows SignTool](https://learn.microsoft.com/en-us/windows/desktop/seccrypto/signtool) ve [Chrome profil gereksinimi](https://developer.chrome.com/blog/remote-debugging-port) erişim 13.12.2026. İmza, sertifika ve dağıtım hesapları doğrulanmadı. Hiçbir harici yayın veya CI başlatılmadı.

## Önerilen çalışma alanı
İlk Cargo workspace apps/daemon ve apps/cli ile crates/core, crates/adapters. Güvenlik, resource, extraction ve MCP önce iç modül. motor işçisi ayrı executable. desktop daha sonra. fetch ve chromium ayrı feature, light varsayılan kapalı ve release allowlist dışında. CEF ABI dar köprü ve platforma özel ownership testleri. Rust güvenliği FFI bellek ömrünü garanti etmez. Derleme bütçesi ilk PoC için -j2, tek ağır iş, 8 GiB boş derleme alanı rezervi ve normal memory pressure koşulu öneridir. Chromium kaynak derlemesi tahmin edilmedi ve planlanmadı. Arşiv önbelleği platform + ABI + güvenilir digest anahtarlı. Her yüklemede doğrula.

Katkı başına kapsam, risk, test izi, lisans ve geri dönüş açıklaması. Kilitli toolchain, Cargo.lock, fmt, clippy warnings-as-errors, test, bağımlılık ve secret tarama. Ayrı güvenilmeyen PR işi imza erişimi alamaz. Native matris, paket smoke ve SBOM sonrası çevrimdışı korunan imza adımı, bağımsız doğrulama, kademeli yayın ve iptal listesi. Ücretsiz CI ancak kota, erişim, log saklama ve dışarı veri aktarımı teyit edilirse. Tahmini maliyet = platform dakikaları × doğrulanmış oran + artifact saklama + imza. Oranlar bilinmiyor. Fork için yerel delta ve taşıma süresini her sürümde kaydet. İki sürüm üst üste 8 saatten fazla taşıma yükü veya kritik düzeltme gecikmesi halinde fork durur. Kritik yamada öneri 24 saat triage, 72 saat güvenli artefakt hedefi, açık risk varsa motor kapalı.
