# Debloat kıyasını yeniden üretme
13.12.2026 TSİ · yalnız izole deney. [Üst protokol](../../docs/research/09-benchmark-methodology.md) · [sonuç](results.md). Yeni bir checkout'ta önce mevcut raw/ dizinini ve üretilen CSV/JSONL dosyalarını arşivle. Depo kökünden çalıştır. Node 24.24.0, Python 3.9.6, macOS arm64, 32 GiB, Mach zaman çarpanı 125/3. Farklı donanımda [timebase.c](../timebase.c) ile yeniden kalibre et.

- [Chrome stable Universal](https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg) 159.0.8154.59, DMG SHA256 6a061f8d62883d5a57366fa40be27493c03d0060aa4bf0371f581a4c3cae135d.
- [Brave 1.101.63 arm64](https://github.com/brave/brave-browser/releases/tag/v1.101.63) Chromium 159.0.8154.59, DMG SHA256 c883f0bc39661af4e8827a171c568a5fcb23d5343bb968e041765253a9992791.
- İmajları salt okunur bağla. Boş geçici dizine ditto --norsrc ile kopyala. Brave bağlanan arşivde Sparkle metadata nedeniyle strict denetimini geçmedi. Kopyada hem codesign --verify --deep --strict hem spctl -a -vv -t execute başarılı oldu. İki paket Notarized Developer ID, Google LLC EQHXZ8M8AV ve Brave Software KL8N8XSYF4. İmza denetimi başarısızsa dur. Sürümler ilerlerse hareketli stable URL ile aynı deney varsayılmaz.
- [Rust dağıtımı](https://static.rust-lang.org/dist/2026-11-27/channel-rust-stable.toml) rustc 1.100.1 20ddd0171 ve rust-std aarch64-apple-darwin xz SHA256 sırasıyla 48a4996564c1abca4cc127fb6c4a074fa3f30a5a4e28541352410507dd994201 ve 8095a1b29a4ea8cc9233515a47aacc7708c2ff79a5b9b914242ce4dff1627b84. Geçici dizinde derlendi, sistem toolchain ve kullanıcı ayarları değişmedi.

```sh
# CHROME_BIN, BRAVE_BIN ve RUSTC doğrulanmış executable yolları
export CHROME_BIN BRAVE_BIN
bash benchmarks/challenge/run.sh
python3 benchmarks/challenge/report.py
D=$(mktemp -d)
"$RUSTC" --edition=2021 -O benchmarks/challenge/governor.rs -o "$D/governor"
export TEST_BROWSER="$CHROME_BIN" GOVERNOR_BIN="$D/governor"
python3 benchmarks/challenge/freeze.py > benchmarks/challenge/freeze.jsonl
python3 benchmarks/challenge/freeze_report.py
python3 benchmarks/challenge/freeze.py --warm > benchmarks/challenge/warm.jsonl
python3 benchmarks/challenge/freeze_report.py --warm
```

## Kapsam ve kontroller
[Eski sürücü](../chrome.mjs), [fixture](../fixtures/load.html) ve [örnekleyici](../sample.py) temel alındı. Eski Chrome 158 sonuçları birleştirilmedi. Pilot sırasında ayrıcalık gerektirmeyen trace verisinde frame listesi boş çıktı. Son ölçümde her sekme için özgün performance.mark ve blink.user_timing trace PID'si, SystemInfo.getProcessInfo rolüyle karşılaştırılır. Bütün sayfalarda 200 öğe, belge numarası ve JS işareti, tam bir görünür sekme, beklenen sürüm, güvenlik tercihi ve bellek baskısı kontrolü. CDP trace son örnekten sonra alındığı için önceki basamağın ölçüm altyapısı sonraki basamakta yaşayabilir. Bir süreçte birden fazla görünürlük sınıfı varsa mixed sütunu kullanılır.

Her tekrar yeni kullanıcı dizini. Ana koşuda arka plan ağını kapatan eski bayrak çıkartıldı. CDP pipe, headless, sessiz ses, ilk çalıştırma ve varsayılan tarayıcı sorusu kapalı, 1280×800 isteniyor. Başlangıç boş sekmesi ve ayarlar okumasının servis maliyeti dahil. idle ayarlar kapandıktan sonraki ilk an. Kişisel eklenti, harici filtre ve reklam isteği yok. Brave'in yerleşik kalkan maliyeti ayrıştırılamaz. Fixture data URL kullandığı için ağ ön yüklemesi, gerçek origin dağılımı ve içerik engelleme kazanımı ölçülmez. Profillerde kimlik bilgisi kullanılmaz. Tarayıcının kendi arka plan bağlantıları mümkün. Site isolation ve sandbox varsayılanı değişmedi, bağımsız saldırı veya TLS testi yapılmadı.

Yükleme sonu a, yaklaşık bir saniye sonraki b. Tablo b footprint medyanı. Her tekrar için (1 − aday/stock) × 100 ve sonra medyan. Aynı koşulda tekrar kimliğiyle eşleme, sırayla kısmen dengeli. Medyan bileşenler toplamı medyan toplama eşit olmak zorunda değil. cpu_ms ana yükleme hariç b−a, kaybolan PID işi eksik olabilir. Araçlara ait ayrı Node/Python süreçleri ana toplamda yok. Anlık örnek gerçek tepe veya günlük integral değil. Sürekli bağlı CDP oturumu otomatik tasarruf davranışını değiştirebilir.

20 JS belgesinde Rust işçisi sahte basınç ve koruma bayrakları alır. Deneyde görünür ve örnek korumalı istek reddi zorunlu, 19 gizli belgeyi Node CDP pipe dondurur. Sıra tek tekrarda canlı → donuk, çiftte tersi. 2 sn pencereler. İlk seri 1 sn, ikinci 6,5 sn ısınma. İkinci seride 3+3 dengeli sıra. Sayaç farkı geçişi de içerir. Gerçek OS pressure, izin, medya ve form tespiti yok. Rust işçisi iki kolda da açık, governor maliyeti olarak yalnız donuk kola ayrıca eklenir. Resume süresi 19 komutun onay süresidir. Bu kod üretim servisi değildir.

## Yerel HTTP karşı kontrolü
```sh
TEST_BROWSER="$CHROME_BIN" python3 benchmarks/challenge/sites.py > benchmarks/challenge/sites.jsonl
python3 benchmarks/challenge/report.py
```
Geçici 127.0.0.1 portu, article.localhost, form.localhost ve app.localhost. Aynı kısa izde yedi uzun makale, yedi taslak form, altı JS döngüsü ve açık shadow root. İlk makale görünür. Son ölçümden sonra 600 başlık, taslak ve düğme metni kontrol edilir. No-store. Üç saniye bekleme. Tarayıcı ilk başlatma zamanı dahil değil. App içeriği dinamik sayaçlı bir fixture, gerçek siteyi temsil ettiği varsayılmaz.

## Hata günlüğü
Pilot Chrome 158, eş sürüm bulununca ayrı tutuldu. İlk trace denemesinde eksik metadata hatası çıktı. Brave başlatma pilotunda da zaman aşımı var. 159 ana serisindeki [Brave girişimleri](attempts.csv) için son hatanın boş çıktısı .failed olarak korunur. İlk iki oturumda Target.createTarget yanıt vermedi, sonraki denemelerde önce Target.getTargets ile hazır olma kontrolü eklendi. 3–5 tamamlandı. 1–2 yeniden denemeleri sırasında ana iş parçacığı örneğinde Sparkle SUUpdater.startUpdateCycle → SUUpdatePermissionPrompt → runModalForWindow görüldü. Başlatma engeli olası, her hatanın nedeni kanıtlanmadı. Tanı amaçlı otomatik güncelleme denetimini açık isteme girişimlerinden biri headless argüman ayrıştırmasında reddedildi, geçici home deneyi de zaman aşımına uğradı. Başarılı kıyaslarda bu değişiklikler yok. Güncelleyici veya güvenlik özelliği kapatılmadı. Üç tamamlanan Brave profili beş tekrar eşiğini karşılamaz. GPU ayrıntıları ve crash handler için tanı koşusunda uyarılar görüldü. Zaman ve yük yorumunda bazı koşuların indirme, derleme veya ayrı freeze kontrolüyle çakıştığını hesaba kat.

14.12.2026 N1.3 yeniden denemesi: 1. tekrar iki kez daha çalıştırıldı (girişim 6–7). DMG yeniden indirildi, SHA256 eşleşti, imza ve notarizasyon doğrulandı; koşu aracın macOS seatbelt sandbox'ı dışındaki orkestratör kabuğundan yapıldı, bellek basıncı %85, günlük Chrome kullanıcının sekmeleriyle açıktı. Her iki girişim de aynı Target.getTargets zaman aşımında düştü; kural gereği iki hatadan sonra duruldu, 2. tekrar hiç denenmedi. Bu girişimlerde ana iş parçacığı örneği ve tarayıcı stderr günlüğü alınmadığından bugünkü engelin nedeni kanıtlanamadı. Kalıcı SUHasLaunchedBefore tercihi bloğu önlemedi; dolayısıyla 13.12 zaman aşımlarının tek açıklaması olarak Sparkle izin penceresi yetersiz kalır. Ölçüm aracının kendi kabuğu sandbox içinde kaldığı için tarayıcıyı doğrudan çalıştıramadı; bu ajan kısıtıdır, tarayıcı bulgusu değildir. Beş tekrar eşiği yine karşılanmadı; karşılaştırma üç geçerli tekrarla keşif düzeyinde kalır.

Ana betik sonrasında başarısız tekrarları arşivleme kontrolü, hata çıkışı ve gereksiz frameId temizliği yapıldı. Benchmark ve freeze sürücüleri aynı giriş kodunu kullanır. Veri ve komutlar sentetik deneylerle sınırlı.

İkinci Chromium kontrolünde TEST_BROWSER geçici 159 Chrome ikilisini göstermeli. Depo kökünde `python3 benchmarks/challenge/second_process.py > benchmarks/challenge/second.jsonl` devamında `python3 benchmarks/challenge/second_process.py --shared > benchmarks/challenge/shared.jsonl` ve `python3 benchmarks/challenge/report.py`. Her iki ağaçta yükleme sonrası 1,2 sn beklenir. İkinci süreç ilk snapshot'ını ilettikten sonra ilk ağaç örneklenene kadar açık tutulur. Ayrı başlatıcılar toplam dışında. Bu test ayarlar sayfasını hiç açmadığı için ana seriyle doğrudan kıyaslanmaz.
