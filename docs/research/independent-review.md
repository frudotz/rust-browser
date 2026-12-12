# Bağımsız teknik inceleme

13 Aralık 2026 · Codex · **Kararım (INFERRED)** çevrimdışı prototipe devam, dış ağlı ajan, kişisel profil, dağıtım ve kaynak tasarrufu iddiası için DUR. En önemli açık, ağ yetkisinin tarayıcı ve fetch yollarında aynı biçimde zorlandığını gösteren bir deney bulunmaması.

[Envanter](03-upstream-inventory.md), [lisans](04-license-and-supply-chain.md), [mimari](05-architecture-options.md), [motorlar](06-engine-capability-matrix.md), [API](07-agent-api-and-parsing.md), [tehdit modeli](08-threat-model.md) ve [ölçüm planını](09-benchmark-methodology.md) yerel kod ve kayıtlara karşı inceledim. Tarayıcı çalıştırmadım, dış kaynakları yeniden doğrulamadım. MEASURED aşağıda mevcut ham kayıtlardan bağımsız hesap anlamında kullanıldı. Hukuki görüş verilmedi.

## Karşı öneri ve kararın duyarlılığı

**F seçeneğini ikiye ayırın.** En güçlü rakip, ajan tarafında yönetilen harici Chromium ve masaüstünde her işletim sisteminin kendi WebView bileşeni. Böylece günlük kullanım ile ajan işlerinin güncelleme ve dağıtım sorumlulukları ayrılabilir. Ekip CEF paketleri, helper imzalama ve yerel pencere bütünleştirmesi için sürekli kapasite ayıramıyorsa bu seçeneği önce denerdim. Bedeli, iki masaüstü adaptörü ve üç farklı davranış kümesi. Kullanıcı ile ajan arasında canlı JS durumunu taşımak gerekirse bu öneri zayıflar. Devir gerekiyorsa aynı ajan tarayıcısında görünür pencere açıp sahipliği değiştirmeyi sınayın. Kişisel profile geçişi devir saymayın.

Tablodaki A ve E için ağırlıklı toplamları 4,00 ve 4,15 buldum. Maliyetten web uyumuna aktarılan her yüzde puan A lehine farkı 0,04 değiştiriyor. **3,75 puan** eşitliğe yetiyor. E teslim sırası olarak kalabilir. Masaüstü için A ve ayrıştırılmış F aynı iki platformda klavye, IME, erişilebilirlik, profil ayrımı, izin iptali, yamalı sürüme geçiş ve görev başına toplam kaynak testinden geçmeli. Özellikle kişisel motor açıkken ayrı ajan tarayıcısının ek maliyetini ölçün. Puan üstünlüğü güvenlik engelini kaldıramaz.

## Yayını durduran bulgular

|Önem|Kanıt ve çelişki|Engeli kaldıracak kontrol · NOT RUN|
|---|---|---|
|Kritik|[P4](../../poc/api/mcp.py) geçerli sid ile duruma erişiyor. İstemcinin sağladığı id ve araç adı doğrudan audit kaydına giriyor. Sabit sayısal kimliklerle geçen test genel maskelemeyi göstermiyor.|İki bağımsız istemcide bilinen geçerli sid ile okuma, iptal ve devir reddedilsin. Audit kimliği içeride üretilsin, eylem sabit listeden seçilsin. Sentetik hassas işaretler istemci alanlarından günlüğe taşınmasın.|
|Kritik|[P0 ve P5](../../poc/api/run.py) yerel soket ve önceden bilinen belge kullanıyor. Tam motora geçişte doğru belge hazır veriliyor. Ağ ilkesi, gerçek yönlendirme ve iptal sonrası trafik sınanmıyor.|Her iki adaptörde aynı izinli ve yasaklı sentetik hedef matrisi, alt kaynak ve worker deneyi. Bağımsız trafik kaydında izinsiz çıkış sıfır. Ağın tamamı denetlenemiyorsa motor çevrimdışı kalsın.|
|Yüksek|05 içindeki UnknownOutcome ile 07 içindeki UNKNOWN_EFFECT aynı belirsiz işlem için farklı adlar. P4 iptali yalnız bekleyen kaydı siliyor.|Tek hata kodu, eylem kimliği ve durum geçişi tanımlayın. Teslim ile yanıt arasında kesilen eylemde otomatik tekrar sıfır, yeni sahip eski yetkiyle işlem yapamamalı.|
|Kritik|03 ve 04 kök lisansları ana dalda inceliyor. 06 için aday CEF 8900448 ve Chromium 158.0.8127.108. Ana dal kaynakları, seçili arşiv ve gerçek Rust özellikleri farklı kanıt kümeleri.|Her platform için dağıtılacak dosyayı sürüm, güvenilir köken, özet, lisans, bildirim ve gerekiyorsa kaynak teslimiyle eşleyin. Native medya bileşenlerini ayrıca denetleyin. Eşleşmeyen dosya veya doğrulanmamış sandbox varsa paket durur. Harici motorun kim tarafından edinilip güncelleneceğini F için de kaydedin.|

## Sayısal çapraz kontrol · MEASURED

[Ham kayıtlar](../../benchmarks/raw/) için inceleme sırasında tamamlanmış ilk üç ortak tekrarı sabitledim. Yedi mod × altı basamak × üç profil = 126 kayıt. Sonraki tekrarları içeren nihai özetle birebir eşitlik beklenmez. Her satırda b içindeki footprint toplamını 2²⁰ ile böldüm, sonra tekrarların medyanını aldım.

|Aktif modda içerik sekmesi|1|5|10|20|50|100|
|---|---:|---:|---:|---:|---:|---:|
|Son örnek MiB|302,00|404,25|531,24|724,05|1348,50|2379,05|

- [Örnekleyici](../../benchmarks/sample.py) ve [özet](../../benchmarks/summarize.py) için 126 satırın 18’inde a kümesinde olup b kümesinde bulunmayan PID var. Nedeni kayıttan ayırt edilemiyor. b üzerinden yapılan fark bu süreçlerin son CPU ve disk işini kaçırabilir. Süreç çıkışlarını ayrıca izlemeden farkları kesin maliyet olarak kullanmayın.
- [Kapatma deneyinde](../../benchmarks/probe.py) beş tekrarda önce, kapatma sonrası ve bir sekme geri eklenince medyanlar sırasıyla 731,73 / 319,23 / 348,87 MiB. Her çift için 100 × (1 − sonra / önce) medyanı %56,37. İlk sekme açık kalıyor, 19 sekme kapanıyor, yalnız bir kopya açılıyor. Kontrol açık kalan ilk belgenin metniyle yapılıyor. En yavaş tekrar 41,27 ms. R05 için her sekmeye ayrı durum verip kapatılan kimlikleri tek tek geri yükleyin ve etkileşime hazır oluşu ölçün.
- [API kaydında](../../poc/api/raw.json) iki tam yanıt yerine ilk yanıt ve fark 358 B yerine 197 B tutuyor. Net azalma %44,97. Tek tam yanıta göre tüm sayfaları almak %64,25 daha büyük. Silme, sıralama, eski taban ve protokol zarfı dahil edilmeden token hedefi çıkarılamaz.
- [Sürücü](../../benchmarks/chrome.mjs) basamak sonucunu durdurma denetiminden önce yazıyor. [Çalıştırıcı](../../benchmarks/run.sh) 100 satırını görünce sonraki denemede dosyayı atlayabiliyor. Diğer sürücü hatalarında kısmi sonuçlar kalabilir. Tamamlanma için başarılı süreç çıkışı, beklenen basamak dizisi, tekil tekrar kimliği, sabit sürüm ve basınç koşulunu birlikte doğrulayın. Başarısız denemeleri ayrı sayın.

[Kaynak şartnamesi](resource-efficiency.md) ve [iş listesinde](performance-backlog.md) önce R04 ile R10 sınanmalı. P7 üç Python işiyle eşzamanlılık sınırını deniyor. Belleğe göre kabulü, oturum adaletini ve G bütçesini doğrulamıyor. 512 MiB örnek oturum sınırı ilk üç tekrarda 10 içerik sekmeli aktif Chrome medyanının bile altında. Bu yalnız kalibrasyon uyarısı. Her iş sınıfı için başlangıç, sürekli yük, iptal ve yeniden deneme maliyetini aynı izde ölçün. Güven aralığı için yeniden örnekleme birimi bağımsız eşlenmiş profil koşusu olmalı. Bir profilin altı basamağını birlikte tutun.
