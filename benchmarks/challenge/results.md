# Chrome sadeleştirme deneyi · 13 Aralık 2026
[Karar matrisi](../../docs/research/debloat-vs-rebuild.md) · [Yeniden üretim, kaynak ve imzalar](README.md) · [ham veri](raw/) · [dağılımlar](summary.csv) · [başlatma hataları](attempts.csv)

## MEASURED · macOS arm64, Chromium 159.0.8154.59, headless
Chrome varsayılanı ve maksimum Memory Saver + ön yükleme kapalı kolu için beşer profil, Brave 1.101.63 için üç tamamlanan profil. Her profilde altı artan basamak. Veri hücreleri son örnek footprint medyanı MiB. Tasarruf sütunu aynı tekrar kimliğinde 100 × (1 − aday / varsayılan) hesaplandıktan sonraki medyan. Negatif daha çok bellek demek. Medyanların oranı farklı olabilir.

|İçerik sekmesi|Chrome|Maksimum + ön yükleme kapalı|Eşlenmiş tasarruf|Brave, keşif|
|---:|---:|---:|---:|---:|
|1|308,56|308,56|%0,50|253,31|
|5|456,87|457,07|−%0,20|386,77|
|10|554,31|557,84|−%0,66|488,21|
|20|763,60|762,99|%0,05|691,38|
|50|1375,06|1373,11|−%0,13|1298,61|
|100|2443,60|2447,08|−%0,07|2341,37|

Chrome'un 30 eşlenmiş gözleminden hiçbiri %40'a ulaşmadı. 100 sekmede aralık −%4,66 ile +%0,37. Varsayılan Memory Saver state 0, agresiflik 1. Diğer kolda 2 ve 2, network prediction 0 → 2. Brave 0, 1 ve 2. Safe Browsing açık, enhanced her iki tarafta varsayılan false. Yalnız tercihler doğrulandı. Politika zorlaması ve otomatik discard gözlenmedi. Hızlı iz ve bağlı debugger günlük tasarrufu göstermez.

### Bileşenler
Tablo tüm Chrome varsayılan koşularında her kategori için ayrı medyan. Ana süreç UI, ağ koordinasyonu ve tarayıcı yöneticilerini birlikte içerir. GPU sütunu süreç footprint'i, ayrı VRAM ölçümü değil. Diğer renderer boş, yedek ve ölçülen frame'lerle eşleştirilemeyen süreçleri içerir.

|Sekme|Browser|GPU|Servisler|Görünür renderer|Gizli renderer|Diğer renderer|
|---:|---:|---:|---:|---:|---:|---:|
|1|59,03|111,19|17,99|19,00|0|100,02|
|20|89,64|92,63|106,85|19,24|334,42|119,56|
|100|178,16|103,52|282,41|17,92|1747,53|114,46|

[CSV](summary.csv) diğer koşulların tamamını verir. Arka plan renderer'larının 100 sekmedeki payı yaklaşık %71,5. Brave'de 20 sekmede browser 118,99 MiB, diğer renderer 26,58 MiB. Toplamı daha düşük olsa da ana süreci daha büyük. Farkı tek başına reklam engellemeye veya UI'ye atfetmek yanlış olur. 78 basamağın 10'unda kaybolan PID var. CPU mutlak maliyeti eksik kalabilir.

### Aynı yerel siteler · 20 sekme
[HTTP fixture](sites.py) · [ham ölçüm](sites.jsonl) · [beş eşleşme](sites.csv). 3 farklı localhost adı, 7 makale, 7 form, 6 JavaScript uygulaması, aynı sırada. 200 belge kontrolü geçti. Medyan Chrome 734,165 MiB, optimize 732,227 MiB. Eşlenmiş fark **%0,476**, aralık **−%1,414 … +%4,748**. %40 eşiği için 734,165 MiB tabanda yaklaşık 440,5 MiB veya altı gerekirdi. Yeni sekme hazırlığı medyanları 27,988 ve 28,017 ms. Bu deney özelinde hedeflenen %50'nin yaklaşık %0,95'i elde edilmiş görünüyor, işaret tekrara göre değiştiğinden pozitif etki kanıtı yok. Gerçek site, reklam ve uzun kullanım genellemesi yapılamaz.

## Rust denetleyici ve CDP
[İşçi](governor.rs) · [sürücü](freeze.py) · [ilk ham](freeze.jsonl) · [ilk özet](freeze.csv) · [dengeli ham](warm.jsonl) · [dengeli özet](warm.csv). İlk beş tekrarda %0,506 medyan net RAM farkı gözlendi. İlk pencere her zaman süreç kaybettiği için daha uzun ısınma ve dengeli sıra ile tekrarlandı.

Altı tekrarda canlı 631,673 MiB, donuk 629,540 MiB. Ek Rust süreç maliyeti 1,172 MiB. Eşlenmiş net fark medyanı **−%0,563**. Önce canlı ölçülürse +%3,37 ila +%4,92, önce donuk ölçülürse −%4,77 ila −%4,50. CPU medyanları 200,19 ve 154,93 ms olsa da canlı ilk sıradayken dondurulan pencere daha çok CPU kullandı. Sıra etkisi nedeniyle CPU kazancı da ilan edilmez. Kayıp PID ikinci deneyde sıfır. Node sürücü iki kolda da hariç. Bu, tüm daemon maliyeti değil.

19 gizli belgede iki saniyelik medyan timer sayısı 38 → 0. Geçici işaretler ve 200 satır korundu, 19 resume komutu medyan 1,586 ms. Görünen kazanç arka plan davranışını değiştiriyor. Geri yüklenen gerçek medya, bildirim, form senkronizasyonu ve etkileşime hazır olma süresi doğrulanmadı. Önceki [kapatma deneyi](../raw/restore.jsonl) farklı mekanizmadır.

## Ayrı ajan tarayıcısı · MEASURED
[İki süreç deneyi](second_process.py) · [ham kayıt](second.jsonl) · [özet](second.csv). 20 sayfa ve başlangıç boş hedefi, ardından aynı anda yeni geçici profilde tek sayfa ve boş hedef. Ayrı ağaçlar PID bazında kesişmedi. Beş çiftte ikinci ağacın medyanı 298,873 MiB, tüm ağaçlar farkının medyanı +278,468 MiB. Ek belge, ikinci motor örneği ve başlangıç yükü birlikte. [Ek kontrol](shared.csv) aynı belgeyi mevcut profilde arka plana ekledi. Tek profilde 21 belge 682,666 MiB, iki profilde 20 + 1 belge 927,585 MiB. Tekrar numarası bazında fark medyanı +246,919 MiB. Tek profilde ek sekme medyan artışı 34,018 MiB. [Ham kayıt](shared.jsonl). Ayrı profilde ek boş hedef, görünür sayfa ve farklı zamanlama da maliyete dahil. Profillerin güvenlik işlevleri eşdeğer değil. Tasarruf uğruna ajan ile kişisel profili birleştirme. Bu karşılaştırma farklı motor performansını göstermez.
