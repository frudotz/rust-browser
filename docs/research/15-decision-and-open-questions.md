# Kararlar ve açık sorular
13.12.2026 · Tamamı proposed. [Bağımsız inceleme](independent-review.md) sonrası öneri çevrimdışı deneylerle devam, kişisel profil, dış ağa yetkili ajan ve dağıtım için NO-GO. Kullanıcı onayı teknik veto koşullarını tek başına kaldırmaz.

|Onay noktası|Öneri|Beklemenin etkisi|
|---|---|---|
|Ürün sırası|Yerel ajan alpha önce, masaüstü paralel yalnız fizibilite|Phase 1 başlamaz|
|Dağıtım ve ürün lisansı|Özgün kod için MIT OR Apache-2.0 adayı. Paket ve codec hakları ayrıca|Dış yayın yapılmaz|
|Platform kapasitesi|Mac ilk deney, Windows x64 doğrulama cihazı ve saat bütçesi ayır|Masaüstü kararı açık kalır|
|Dış gider ve kalıcı kurulum|Şimdilik sıfır yeni hizmet. Toolchain kurulumu, imza hesabı ve ücretli CI ayrı yetki|P1–P3 ve release testleri bekler|

## Mühendislik soruları
- Broker ağ politikasını her Chromium alt isteğine uygulayabilir mi? A03 trafik kanıtı yoksa yalnız yerel fixture.
- Aynı ajan sürecinde görünür devir mümkün mü? İki platformda kullanıcı kontrolü ve eski yetkinin iptalini ölç.
- F2 ile A arasındaki toplam güncelleme ve UX farkı nedir? F01/F02 ve iki sürüm provası.
- Geri yükleme için kabul edilebilir gecikme ve veri kaybı nedir? Varsayım durum kaybı sıfır, ek p95 500 ms. Kullanıcı araştırmasıyla doğrula.
- Geniş hedef güvenilir mi? Eşdeğer düşük sekme, medya ve ajan izlerinde R10 ve R04 sonrası yeniden değerlendir.

## İnceleme karşılıkları
İstemci kontrollü audit alanları daraltıldı, marker testi geçti. Ortak hata adı UNKNOWN_EFFECT. F1 ve F2 ayrıldı. 19 belgenin hepsi yeniden açıldı ve durum kaybı raporlandı. Sürücü kontrolü sıkılaştırıldı. PID farkı hesaplandı. Sahiplik, trafik, CEF arşiv ve lisans eşleşmesi halen engel. İnceleme ilk üç Chrome tekrarını kapsar. Son değişiklikler koordinatör doğrulamasından geçti, ikinci bağımsız denetim yapılmadı.
