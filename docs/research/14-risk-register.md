# Risk kaydı
13.12.2026 · INFERRED. Olasılık ve etki nitel. Kritikler kapanmadan ilgili özellik açılmaz.

|ID|Olasılık / etki|Tetikleyici|Önlem ve kapanış kanıtı|Sahip|
|---|---|---|---|---|
|K1|yüksek / kritik|Ajan egress veya oturum sınırı belirsiz|Ağ kapalı kalır. İki bağımsız istemci, aynı sid ve farklı sahip, redirect/worker dahil bağımsız çıkış kaydı|Güvenlik|
|K2|orta / kritik|Eski motor veya sahipsiz güncelleme|Asgari güvenli build ve kill switch. İki sürümde imzalı yama provası|Release|
|K3|yüksek / kritik|CEF helper sandbox açılmıyor veya Servo hedefi desteklemiyor|Etkilenen adaptörü kapat. İki OS'te doğrulanmış süreç yetkileri ve izolasyon|Motor|
|K4|yüksek / yüksek|Dağıtım dosyası ve lisans eşleşmiyor|Paket bekler. Dosya bazlı SBOM, marka ve medya onayı|OSS|
|K5|yüksek / yüksek|%50 yalnız durum atılarak sağlanıyor|Hedefi araştırmada tut. Eşdeğerlik, gecikme ve bellek güven aralığını birlikte değerlendir|Perf|
|K6|orta / kritik|Eksik DOM başarılı veya işlem tekrarlanıyor|Partial ve UNKNOWN_EFFECT. Kayıp cevap, eski ref ve ücret alanı testleri|API|
|K7|orta / yüksek|DPI/IME/AX veya GPU entegrasyonu kırılıyor|Native child ile sistem WebView karşılaştır. Video ve yardımcı teknoloji kabulü|UI|
|K8|yüksek / orta|Süreç örnekleminde eksik CPU veya yanlış payda|Çıkış olaylarıyla uzlaştır. Süreç churn fixture ve Instruments karşılaştırması|QA|
|K9|orta / yüksek|Analiz günlüğünde veri sızıntısı|Sabit olay şeması ve iç kimlik. Canary redaksiyon testi ve saklama sonu silme|Güvenlik|
