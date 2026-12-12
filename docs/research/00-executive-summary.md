# Phase 0 · Yönetici kararı
13 Aralık 2026 · **Koşullu fizibilite. Çevrimdışı doğrulamaya devam. Üretim, dış ağa yetkili ajan, kişisel profil ve dağıtım için NO-GO.** Araştırma paketi hazır, deney matrisi eksik. Yerel ürün için en düşük maliyetli başlangıç, yalnız izinli belgeleri okuyabilen bir ajan aracıdır. Tam masaüstü uyumluluğu veya tasarruf kanıtlanmadı.

## Öneri · INFERRED
Önce kullanıcı onaylı E kapsamı. Rust çekirdeği, statik belgede sınırlandırılmış HTTP ve parser, gerektiğinde ayrı geçici profilli yönetilen Chromium, MCP stdio ve CLI. Ağ denetimi kanıtlanana dek yalnız çevrimdışı fixture. Kişisel motor paylaşımı yok. Masaüstü kararında CEF native child ile sistem WebView seçeneklerini iki platformda sınayın. Servo hedef sandbox engeli nedeniyle açık web adayı değil. Chromium fork bakım yükü bugünkü ekibe uygun görünmüyor. E ve A puanları 4,15 ve 4,00. Ağırlıklarda 3,75 puanlık kayma sonucu değiştirebilir.

## Ölçülen ve beklenen
- **MEASURED** Chrome headless, 45 geçici profil ve 270 sentetik basamak. Aktif 1/20/100 sekmede son footprint medyanı 300,6 / 726,8 / 2379,8 MiB. 40 basamakta kapanan süreç nedeniyle CPU ve disk eksik olabilir.
- **MEASURED** 20 belgeden 19'unu kapatma sırasında %56,06 bellek düşüşü. Hepsi yeniden açılınca 735,4 MiB başlangıca karşı 730,0 MiB. 95/95 metin döndü, 95/95 geçici JS durumu kayboldu. Bu yol işlev kaybı içeriyor.
- **MEASURED** Sabit o200k_base akışında tam + fark 375, iki tam yanıt 429 token. %12,59 azalma. Sayfalama aynı görevde 575 token. Gerçek fatura ve abonelik etkisi bilinmiyor.
- **HYPOTHESIS** Önce motoru gereksiz yere başlatmamak ve eşzamanlılığı bütçelemek. Günlük %50 ana, %70 ileri hedef. Statik ajan %70 RAM, %50 CPU ve %60 token. Eşdeğer koşullarda hiçbir oran doğrulanmadı.
- **NOT RUN** CEF/Rust, GPUI entegrasyonu, Servo, tam tarayıcı matrisi, uzun ve gerçek oyun/AI yükü, enerji, GPU belleği, gerçek ağ trafiği ve WPT.

## İlk beş risk ve karar
Ajan yetki sınırı, motor güncellemesi, platform sandbox desteği, arşiv ve lisans kökeni, tasarrufun durum kaybına dayanması. [Bağımsız inceleme](independent-review.md) bu engelleri açık tutuyor. Kalan fizibilite 100–240, ajan alpha 280–540 geliştirici-saat tahmini. Ücretli hizmet başlatılmadı. Kotalar ve gerçek ajan maliyeti bilinmiyor. Kullanıcı kararı gerekenler ürün sırası, Windows test kapasitesi, kalıcı toolchain ve dağıtım lisansı. Phase 1 için ayrıca açık onay gerekir.

[Kanıtlar](evidence-index.md) · [Sonuçlar](10-benchmark-results.md) · [Karar listesi](15-decision-and-open-questions.md) · [Dashboard](../../knowledge/00%20-%20Home/Home.md)
