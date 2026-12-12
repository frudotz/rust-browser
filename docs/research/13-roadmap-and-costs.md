# Yol haritası ve efor
INFERRED · tek geliştirici eşdeğeri, altyapı ve inceleme dahil planlama aralıkları. Paralel araştırma gerçek cihaz doğrulamasını kısaltmaz. Tutar = saat × ekibin gerçek saat maliyeti + doğrulanmış dış gider. Fiyat, takvim ve abonelik varsayılmadı.

|Faz|Giriş|Çıkış / durdurma|Risk|Saat|Güven|
|---|---|---|---|---:|---|
|0 kalan deneyler|Bu kanıt paketi|P1–P3 ve izolasyon, lisans, eşdeğer ölçüm. Sandbox yoksa ilgili yol kapanır|Cihaz ve binary|100–240|düşük|
|1 ajan alpha|Açık onay ve güvenli test altyapısı|İzole salt okuma, izin ve çıktı doğruluğu, gerçek MCP istemci, güncelleme tatbikatı. Egress denetlenemiyorsa sadece yerel fixture|Yan etki ve eksik veri|280–540|orta-düşük|
|2 native alpha|1 ve iki platform P1/P2|Günlük temel iş akışı, TLS, a11y, crash, input, imzalı test paketi. OSR başarısızsa child window|IME, compositor|480–1000|düşük|
|3 deney|1 ölçüm tabanı, 2 kaynak izleri|Hafif motor yalnız güvenli ve net kazançlıysa. Başarısızsa tek motor ve governor kalır|Çift motor bakımı|180–480|düşük|
|4 dağıtım|1/2 ve seçilen 3 kapsamı|SBOM, lisans, güncelleme ve geri dönüş provası, bağımsız güvenlik incelemesi, platform kabulü|Yama gecikmesi|360–800|düşük|

Tüm fazlar 1400–3060 saat, deneysel faz seçime bağlı. Üretim geliştirmesi için izin yok. Aşağıdan yukarı [backlog](backlog.md) tahminleri bu aralıklara dahildir. 17 deneyin tamamını otomatik olarak yol haritasına ekleme. En yüksek belirsizlik motor sürümleri arasındaki taşımalar ve gerçek site regresyonları. İki ardışık sürüm provası sonrası tekrar tahmin et.
