# Faz 0.3 — MV3 eklenti uyumluluğu ve güvenlik denetimi

**Karar önerisi.** İlk dağıtımda üçüncü taraf eklentileri kapalı tutun. Önce CEF 158 Chrome Style ile özgün manifesti ve yerleşik izin arayüzünü sınayın. Aynı kullanıcı kararıyla Chrome'dan geniş yetki alan tek bir işlem bile sürümü durdursun (§1–5, §14, §18, B).
**En ciddi bulgu.** İki ürün de geçici erişimi kalıcı site erişimine çevirebiliyor. Olağan kurulum bu kapsamı gösteriyor. İçe aktarma ise dönüştürülen paketi ikinci bir izin teklifi olmadan kuruyor (§2–3). Güncelleme karşılaştırması da bazı yeni hostları atlayabiliyor (§14).

## Kanıt sınırı ve okuma anahtarı

- `O` = `.cache/upstream/orbit` @ `5e0e2ddb1e9d74287c483c07fa1b717b436572f5`. `S` = `.cache/upstream/stanene` @ `a57ba17590968ad1eea20937c760d7d49a605a1b`.
- `G` = `.cache/upstream/gpui-cef` @ `6b6a1d0d34e55519ff228fce5e109d331be2e9fb`. `C` = `.cache/cef-158.0.7/include/`, CEF `89004482e7003e635a6178275ac8c294c1512103`, Chromium 158.0.8127.108 (`.cache/cef-158.0.7/README.txt:5–12`).
- `E` = `app/src/extensions.rs`, `X/` = `app/src/extensions/`, `H` = `app/src/browser/extensions.rs`, `B/` = `app/src/browser/extensions/`, `F/` = `crates/gpui-cef/src/platform/cef/`, `P` = `F/devtools_pipe.rs`. `O+S` aynı yol ve satırlar demektir. Aralıklar iki uç dahil.
- Uygulamalar `cef 158.0.0+158.0.6` kilitli. C başlıkları komşu yama sürümünün API sözleşmesidir. S'nin Chromium pini 158.0.8127.89 (`O Cargo.lock:934–935`, `S Cargo.lock:852–853`, `S pins.json:2–6`).
- Statik inceleme. Aşağıdaki riskler kaynak akışından çıkarım, testler öneridir. Gerçek paket kurulmadı. Orbit’in mevcut temel işlev testi beş API adının varlığını yokluyor, izin davranışını ölçmüyor (`O scripts/smoke_test.py:473–490,1046–1063`, `O+S X/SECURITY.md:3–5`).
- Karşılaştırma birimi tek köprü ailesi. Marka adları eşitlenince `X/identity.rs:1–132`, `X/manage.js:1–67`, `X/page.js:1–45` ve `app/src/dev.rs:1–129` aynı. `X/access.rs` farkı eski şema testi (`O:428–430`, `S:428–429`). Kod, güncelliğini yitirmiş güvenlik notuna üstün tutuldu (§12, §19).

## On dokuz güvenlik denetimi

### 1. Geçici activeTab izni ve geri alma

[Chrome activeTab](https://developer.chrome.com/docs/extensions/develop/concepts/activeTab) kullanıcı eylemiyle ilgili sekmeye geçici erişim verir. Aynı kökende kalır, başka kökene geçiş veya kapanışta biter. Tarayıcıya ait kısıtlı sayfalarda geçmez.
O, izin varsa eklenti → sekme → HTTP(S) kökeni kaydeder. Okumada yalnız sekme kimliklerini kullanır. Köken temizliği 50 ms gecikmeli eşitlemeye bağlıdır. Asenkron ekran görüntüsü dönerken tekrar kontrol yoktur (`O H:69,1579–1630,2058–2093,2229,2328`, `O B/menus.rs:135–149`, `O+S X/access.rs:148–160`).
S, okurken kökeni karşılaştırır ve görüntüyü teslim etmeden önce yetki ile kökeni tekrar sınar. Bu iyileştirme Rust köprüsüyle sınırlıdır (`S H:1259–1306,1753–1806,3472–3478`, `S B/menus.rs:155–175`).

### 2. activeTab + scripting ile kapsam genişlemesi — kritik

Her iki zorunlu izin varsa ve mevcut hostlar “her site” sayılmıyorsa hazırlama aşaması `host_permissions` dizisine `<all_urls>` ekler. Tek başına `activeTab` bu dalı tetiklemez. Tek bir `https://*/*` kalıbı da eklemeyi engeller (`O E:1130–1151,1323–1331,2203–2236`, `S E:907–928,1183–1192`).
Böylece Chromium'un gördüğü kapsam kullanıcı tıklamasından ve Rust'ın köken kaydından bağımsızlaşır. Gerekçe Alloy'da yerleşik eylem yolunun eksikliği ve `Extensions.triggerAction` için Chrome penceresi gereksinimidir (`O+S X/SECURITY.md:110–114`, `O E:1137–1142`).
Olağan istem, değiştirilmiş manifestten geniş erişim metni üretir. Dönüşüm otomatik yapılır, geçici izinde kalma seçeneği sunulmaz (`O E:1098–1123,1185–1190`, `S E:875–900,962–967`, `O+S B/install_prompt.rs:260–279,469`).

### 3. İsteğe bağlı izinler ve onay yolları — kritik

`nativeMessaging`, `optional_permissions` içinden çıkarılıp zorunlu listeye taşınır. Kod bunu Alloy'un izin diyaloğu eksikliğiyle açıklar. Tüm isteğe bağlı izinler topluca açılmıyor (`O E:1071,1344–1365,2364–2385`, `S E:848,1205–1226`, [Chrome Permissions](https://developer.chrome.com/docs/extensions/reference/api/permissions)).
İçe aktarma seçilmiş kimlikleri indirir, hazırlar ve olağan teklifi atlar. İlk açılışta seçilen uBlock Origin Lite da bu yolu kullanır. Önceki tarayıcıdaki seçimi genişletilmiş izinlere onay saymayın (`O H:2499–2539`, `S H:2201–2240`, `O+S app/src/browser/onboarding.rs:200–216`).

### 4. Host yetkileri ve gerçek uygulama noktası

`Access` özgün manifestin zorunlu API ve host listelerinden kurulur. Yedek okunamazsa güncel manifest kullanılır. `abilities` ve `reach` ise dönüştürülmüş dosyadan gelir (`O E:984–989,1185–1190`, `S E:761–766,962–967`).
Köprü `tabs`, eşleşen host veya geçici izin yoksa URL, bekleyen URL, başlık ve simgeyi sekme ve olaylardan siler. Host eşlemesi `file:` adresini dışlar. `tabs` ayrı bir yetki yoludur (`O+S X/access.rs:12–40,50–96,208–255`).
Bu filtre, Chromium'un doğrudan uyguladığı `scripting`, `cookies` veya `webRequest` erişimini daraltamaz. JS içinde yöntem değiştirmek de kötü niyetli eklentiye karşı yetki sınırı kurmaz (`O+S X/access.rs:1–6`, `O X/shim.js:273–339`, `O X/SECURITY.md:115–117`, `S X/SECURITY.md:115–119`).

### 5. Eklentiler arası gezinme ve gizli host

Köprü URL çözümleyicisi HTTP(S), `about:blank` ve eklentinin kendi sayfalarını kabul eder. Yerleşik `tabs.update` yoluyla başka bir gizli hostun yönlendirilebildiği iki depoda da belirtilir. Gözlemci yükleme bitince geri döndürür. Kesinti riski kalır (`O+S X/access.rs:176–206`, `O H:990–1020`, `S H:843–867`).
S, yeni sekme için aynı eklenti kimliğini arar. CEF filtresi çekirdek ve dosya **hedeflerine** gidişi sınırlar. Genel HTTP(S) hedefine giden gizli hostu bu kural tek başına sabitlemez (`O app/src/browser/links.rs:338`, `S app/src/browser/links.rs:289–313`, `S app/src/main.rs:666`, `S F/page.rs:412–449,1161–1182`).

### 6. Profiller arası yükleme — kritik

En az bir profilde açık dizinlerin birleşimi süreç geneline tek `--load-extension` olarak verilir. Komut profil seçmez. `Extensions.loadUnpacked` çağrısında da yalnız yol vardır (`O E:549–558`, `S E:452–461`, `O app/src/main.rs:648–649`, `S app/src/main.rs:645–646`, `O+S P:141–152`, `O P:295–302`, `S P:293–300`).
Her kalıcı profilde ayrı depoyla yükleme ve canlı yüklemenin yalnız ana profili etkilemesi **CEF 156 gözlemi**. Bu ortak not 158 için kanıt sunmuyor (`O+S app/src/browser/profiles.rs:3–18`).
Üyeliği olmayan kopya, çekirdek hazır olunca `management.setEnabled` ile kapatılır. İlk worker veya içerik betiğinden önce engelleme garantisi yok. `spaces.json` atomik yazılır, kayıt yoksa ana profil varsayılır (`O H:785–821`, `S H:665–699`, `O+S X/core.js:31–34`, `O E:150,740–763`, `S E:135,477–500`).

### 7. Ayrıcalıklı çekirdek

`orbit-core` ve `stanene-core` farklı sabit anahtarlarla `debugger`, `management`, `history`, `browsingData`, `privacy` ister. CSP betiği kendi kökeniyle sınırlar, çerçevelenmeyi ve nesneleri yasaklar. Manifestte web'e açık kaynak listesi yoktur (`O E:70–86`, `S E:61–77`).
`core.js` gizli `host.js` olarak yazılır. Hedefleri sekmelerle eşler ve eklentileri açıp kapatır. Yönetim ve sayfa kanalları aynı kökene güvenir. `textContent` ve ikinci tıklama arayüz önlemidir. Kanal aynı kökendeki gönderenlerin yetkilerini ayırmaz (`O E:272–296`, `S E:251–270`, `O+S X/core.js:6–34`, `O+S X/manage.js:3–47`, `O+S X/page.js:5–40`).

### 8. Konsol kaynağı, gönderen ve çerçeve

Host webview'ında `message_source` tam betik URL'sidir. Konsol satırında kaynak eşitliği ve mevcut sayfanın aynı dizin öneki birlikte aranır. Kaynak adı tek başına güvenilir sayılmaz (`O E:441–449`, `S E:348–356`, `O F/handlers.rs:534–555`, `S F/handlers.rs:525–546`, `O crates/gpui-cef/src/lib.rs:230–246`, `S crates/gpui-cef/src/lib.rs:228–244`).
Çekirdek ayrıca işleme anında tam host URL'sini denetler. Üçüncü taraf `host.js` alt çerçevede durur. Shim, olay işaretini ve `sender.url === hostPage` koşulunu arar (`O H:1067–1085`, `S H:909–927`, `O E:539–542`, `S E:442–445`, `O+S X/host.js:6–10`, `O X/shim.js:192–207`, `S X/shim.js:183–198`).
CEF'in bildirdiği kaynak ve gönderen alanlarının gerçek değerleri çalışma zamanı kanıtı bekliyor (`O X/SECURITY.md:139–141`, `S X/SECURITY.md:141–143`).

### 9. IPC, yanıtın alıcısı ve kimlik doğrulama

Shim istek kimliği üretir, `BroadcastChannel` üzerinden teyide dek tekrarlar. Host yinelenen çağrıyı süzer, JSON'u konsola yazar. Rust kimliği webview aboneliğinden alır, yöntemi ayrıştırır ve ilgili API iznini denetler (`O X/shim.js:77–131`, `S X/shim.js:68–122`, `O X/host.js:14–47`, `S X/host.js:13–46`, `O H:1043–1051,1520–1541,1822–1898`, `S H:885–894,1197–1218,1528–1594`).
Yanıt o andaki ana çerçevede JS olarak çalıştırılır. Bu yolda çağrının başladığı belge kimliğiyle eşleştirme görünmüyor. Gezinme sırasında bekleyen yanıtı iptal edin. Veri sızıntısı deneyle gösterilmedi (`O H:1560–1568`, `S H:1237–1246`, `O F/mod.rs:1134–1142`, `S F/mod.rs:1158–1165`).
`identity` dönüşü `https://<id>.chromiumapp.org/` önekiyle sınırlı. Google akışı profil hesabı yerine token yönlendirmesi kuruyor. Süre en fazla 366 gün. Yanıt sahibi eklentiye dönüyor. OAuth eşdeğerliği ayrıca sınanmalı (`O+S X/identity.rs:9–15,44–71`, `O+S B/windows.rs:369–378,403–424`, `O X/shim.js:452–473`).

### 10. CRX3 geliştirici imzası ve mağaza yayıncı kanıtı — kritik

İki ayrıştırıcı da anahtarın SHA-256 özetinin ilk 16 baytını imzalı kimlikle, türetilen kimliği istenenle karşılaştırır. RSA PKCS#1/SHA-256, bağlamı, uzunluğu, imzalı başlığı ve ZIP'i doğrular. Eski 1024 bit anahtarlara izin verir (`O X/crx.rs:3–21,111–169`, `S X/crx.rs:11–29,119–177`).
Yalnız eşleşen RSA kanıtı seçilir. Güvenilen Web Store yayıncı anahtarına ait ikinci kanıt aranmıyor. Geliştirici anahtarının ele geçirilmesi halinde mağaza onayı kanıtlanamaz. Mağaza kanalında iki kanıtı da şart koşun (`O X/SECURITY.md:126–128`, `S X/SECURITY.md:128–130`).

### 11. Yerel klasör ve kimlik çakışması

Mağaza anahtarı yoksa manifestteki açık `key` hedef dizini belirleyebilir. Çekirdek kimliği özel olarak korunur. Diğer kimlikler için özel anahtar sahipliği gösterilmez (`O E:1369–1403,1415–1437`, `S E:1230–1264,1276–1298`).
Kullanıcı klasörü kabul ettiğinde kayıtlı aynı sürüm korunur, farklı sürüm ortak dosyaların yerini alabilir. Yerel paketleri ayrı geliştirici profiline alın ve mağaza kimliğini devralmalarını reddedin (`O E:1478–1500`, `S E:1339–1361`).

### 12. Kurulum kaydı, geçiş ve dosya bütünlüğü — kritik

O, imzasız `installed.json` içinde klasör ve sürümü tutar. Kayıt eksikse mevcut dizinleri benimser. Geçişten önce eklenen dosya da güven kazanabilir. Bozuk kayıt boş sayılır. Kaydın silinmesi ve kurtarılamaması geçişi tekrar açabilir (`O E:154,836–864,875–917,927–945`).
S'nin imzalı sürümü eksik kaydı benimsemez, doğrulanamayan kaydı boş sayar. Keychain'deki 32 baytlık anahtarla HMAC-SHA256 uygular. Anahtar yoksa yazma reddedilir. Geliştirme kipinde doğrulama atlanır (`S E:573–625,648–681`, `S app/src/prefs.rs:247–292`, `S app/src/keychain.rs:100–126,181–195`).
İki üründe de sürüm aynı kalırken değişen JS, kayıt karşılaştırmasının dışında kalır. Hazırlama `_metadata` dizinini kaldırır. O'nun worker yenileme özeti yalnız manifest, sarmalayıcı ve köprü dosyalarını içerir (`O E:595–616,913–918,1425–1432`, `S E:690–695,1286–1293`).
Kaynak, kimlik, sürüm, tam dosya özetleri, profil üyeliği ve onaylanan izinleri tek doğrulanmış kayda bağlayın. Eksik kayıt veya içerik uyuşmazlığında eklentiyi karantinaya alın (§6, §11–12).

### 13. ZIP, yol geçişi ve kaynak tüketimi

İndirme okuması 512 MiB ile kesilir. Açılmış boyut sınırı 2 GiB, tanımlı girdi sınırı 100.000. Standart ZIP sayacı 16 bit ve 65.535 işareti reddedildiği için bu sayı sınırı önce devreye girmez (`O E:158,1616–1623`, `S E:141,1476–1488`, `O X/crx.rs:10–12,195–205,230–233`, `S X/crx.rs:18–20,239–262`).
İki kopyalayıcı da sembolik bağ ve özel dosyaları reddeder. `clean_path` boş bileşen, üst dizin, ters eğik çizgi ve NUL'u dışlar. Tarama ile kopyalama ayrı işlemlerdir. Yerel kaynağı sabit tutan dizin tanıtıcıları tercih edin (`O E:993–1005,1203–1218,1239–1250`, `S E:770–782,980–995,1091–1102`).
O merkez dizindeki beyanları toplar, ardından `/usr/bin/unzip` çağırır ve uyarı kodu 1'i kabul eder. Rust tarafında gerçek açılan baytlar sayılmaz (`O X/crx.rs:208–233`, `O E:1625–1659`).
S süreç içinde son kayıt sınırını, ZIP64 alanlarını, türleri, yinelenen dosya adlarını ve yerel başlık adını denetler. Yeni dosya oluşturur, 0700/0600 kipleri kullanır, açılan gerçek boyutu ve CRC'yi kontrol eder (`S X/crx.rs:217–262,288–322,346–368,391–450`).

### 14. Güncellemede izin artışı ve sürüm bağı — kritik

O sorguda sabit 158 gönderir. S motorun ana sürümünü alır. Sorgu yanıtındaki daha yeni sürüm kimliği seçilir, paket kimlikle yeniden indirilir. Uygulama öncesi paketin sürümünü bu cevaba bağlayan bir kontrol görünmüyor (`O X/updates.rs:5–41,55–74`, `S X/updates.rs:5–64,77–96`, `O E:1510–1538`, `S E:1371–1399`, `O+S B/updates.rs:74–99,137–175`).
`reach` zorunlu izinleri, hostları ve içerik betiği eşleşmelerini tek kümede birleştirir. Yeni yetenek yoksa otomatik uygular. Artışta etkin eklenti için boş istem yuvası varsa bekletir, aksi halde paketi atar (`O E:1078–1096,1541–1566`, `S E:855–873,1402–1427`, `O+S B/updates.rs:137–159`).
**Statik karşı örnek.** Yalnız host kapsamı `https://*/*` iken `<all_urls>` olursa iki sürüm de aynı genel uyarıyı alır. Yeni kalıp döngüde atlanır. HTTP yetkisi artarken fark boş kalabilir (`O E:1105–1113,1130–1135,1541–1566`, `S E:882–890,907–912,1402–1427`).
Şema, host, içerik betiği kapsamı ve API izinlerini ayrı karşılaştırın. Belirsiz veya genişleyen her farkı her etkilenen profilde yeniden onaylatın. İndirilen sürüm hem beklenen sürüme eşit hem kurulu sürümden büyük olsun (§6, §14).

### 15. Kaldırma ve geri alma

Başka profil kullanıyorsa yalnız yerel üyelik kaldırılır. Son üyede canlı kaldırma denenir. Zaman aşımı başarı kabul edilir. Kayıt silme ve doğrudan alt dizini kaldırma ayrı işlemlerdir. Çekirdek hariç tutulur (`O H:2763–2789`, `S H:2446–2471`, `O P:305–311`, `S P:303–309`, `O E:957–968,1574–1593`, `S E:734–745,1435–1453`).
Yeni dizinin taşınması başarısızsa eski dizin geri taşınmaya çalışılır. Başarılı taşımadan sonra eskisi kayıt yazılmadan silinir. Kayıt veya canlı yükleme hatasında bütün işlem geri alınmaz (`O E:1448–1475`, `S E:1309–1337`, `O+S B/updates.rs:164–175`).
İşlem günlüğü tutun, kayıt ve motor onayına dek eski sürümü saklayın. Zaman aşımında yüklü kimlikleri yeniden sorgulayın. Kaldırma ile kalıcı veriyi silme kararlarını ayırın (`O P:330–338`, `S P:328–336`, `O E:1574–1576`).

### 16. Native Messaging

Başlangıçta iki 1Password ve bir Bitwarden yardımcısının kayıtları Chrome, Chromium, Brave ve Edge dizinlerinde aranır. İlk eşleşen `name` ile JSON kopyalanır. Bu adım yürütülebilir dosyanın imzasını veya `allowed_origins` listesini doğrulamıyor (`O app/src/main.rs:615–618`, `S app/src/main.rs:612–615`, `O E:168–180,1682–1717`, `S E:149–161,1514–1549`).
S imzalı sürümde ev dizinini sistem hesabından alır, O ortam değişkenini okur. Otomatik aktarımı kapatın. Ayrı kullanıcı onayı, sabit yardımcı kimliği, imzalı ikili ve tam eklenti kökeni isteyin (§3, §11, `S app/src/brand.rs:59–92`, [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)).

### 17. Uzaktan hata ayıklama

`ORBIT_DEBUG_PORT` ve `STANENE_DEBUG_PORT` varsayılan olarak kapalıdır. Geliştirme ve ad-hoc paketleri bu ayarı kabul eder. İmzalı sürüm ortam kancalarını ve dış Chromium anahtarlarını yok sayar. Karar derleme anındaki `*_SIGNED_RELEASE` varlığına bağlıdır (`O+S app/src/dev.rs:18–55`, `O xtask/src/bundle.rs:24,220–225`, `S xtask/src/bundle.rs:24,216–221`, `O app/src/main.rs:635–667`, `S app/src/main.rs:632–666`).
Dahili CDP borusu ayrı kalır. FD 3/4 ve kapatılma bayrakları kullanılır. `--remote-debugging-pipe` ve `--enable-unsafe-extension-debugging` sürecin kendi seçenekleridir. TCP kapalıyken de yükleme, kaldırma ve yakalama yetkisi vardır (`O+S P:33–86,125–152`, `O P:295–327`, `S P:293–325`, `O F/handlers.rs:91`, `S F/handlers.rs:103`).
Bu anahtarın üçüncü taraf `chrome.debugger` üzerindeki etkisi kaynakta açık soru. Üretimde dahili boruyu ve güvensiz anahtarı kaldırın. İmzalı paketi gerçek kullanıcı verisi olmadan ayrıca sınayın (`O+S P:128–135`).

### 18. Gizli pencere ve ajan profili

Özel ve ajan pencereleri normal hub bağlantısını atlar. Özel pencere bellekteki istek bağlamını seçer. Ajanın ayrı profil dizini vardır. Bu kod üç durumu ayırır (`O app/src/browser.rs:939–945,1598–1605`, `S app/src/browser.rs:937–943,1589–1596`, `O+S app/src/browser/profiles.rs:37–48`, `O F/mod.rs:479–489,523–531`, `S F/mod.rs:489–499,533–541`).
Köprünün ürettiği pencere ve sekme nesnelerindeki sabit `incognito: false` motor politikasını kanıtlamaz (`O H:1656,2179,3186`, `S H:1348,1895,2836`).
CEF boş önbellek yolunu gizli kip sayar. Global yüklemenin gizli bağlamda eklenti kodu çalıştırıp çalıştırmadığı **158 için doğrulanmadı**. Mevcut özel pencere testi çerez ve oturum ayrımını ölçer (`C cef_request_context.h:162–164`, `O scripts/smoke_test.py:2104–2143`, §6).
Özel erişim varsayılan kapalı kalsın. [Chrome incognito](https://developer.chrome.com/docs/extensions/reference/manifest/incognito) için `spanning`, `split`, `not_allowed` ayrı sınanmalı. `split` bile `storage.local` ve `storage.sync` ayrımı sağlamaz. Ajan profili için koşulsuz sıfır yükleme isteyin (§6, §18).

### 19. Orbit → Stanene güvenlik farkı

- **PR #9** `S bb97a0cff88296cdfb6e87c5cbfddaa4e6a83050` imzalı kayıt ve ev dizini, sıkı ZIP, canlı köken ve yakalama kontrollerini ekledi (§1, §12–13, §16). S'nin imzasız kayıt ve koşulsuz geçiş anlatımı imzalı sürüm için eskimiştir (`S X/SECURITY.md:99–105,123–127`).
- Aynı değişiklik genel menü tablosunu profil bazında ayırdı, seçimde üyelik kontrolü getirdi. Ana profile yönlendirme artık çekirdek kimliğini arar. XHTML ve yorum atlama desteği eklendi (`O B/menus.rs:23–39`, `S B/menus.rs:23–39,155–169`, `O app/src/browser/profiles.rs:79–84`, `S app/src/browser/profiles.rs:79–88`, `S E:1034–1047,1168–1181`).
- **PR #16** `S d60e3706a0ef2e8f2ae051b97f20105722c56dd4` 1Password uyumu için #9'daki çift reddi değiştirdi. Hazırlamada zorunlu veya isteğe bağlı `debugger` reddedilir, `management` iki listeden silinir. Diskten yüklemede üçüncü taraf için ikisi de reddedilir (`S bb97a0c app/src/extensions.rs:997–1005`, `S E:616–625,997–1032,1121–1130,1183–1185,1824–1855`).
- S, mevcut `management` nesnesinde eksik `getAll` için boş liste döndürür. O, çekirdeği değiştiren iki yöntemi JS'de süzer ve iki izni uyarı metnine dahil eder. S'nin kısıtları §2–3, §6, §10–11 ve §14'ü çözmez (`S X/shim.js:333–349`, `O X/shim.js:342–355`, `O E:1072–1073,1258–1274,1323–1342`).
- Güncellemeden sonra O diğer profillerde yeniden başlatmayı tetikler. S, ana profilde kapalı paket için diğer profillerin yeni sürüme sonraki açılışta geçeceğini belirtir. Güvenlik düzeltmesinin her profilde çalışan sürümünü ölçün (`O B/updates.rs:180–198`, `S B/updates.rs:180–192`).

## Mimari karşılaştırma ve dağıtım kararı

### A — CEF Alloy ve JS köprüsü

O ve S yerel alt görünümde Alloy seçiyor, ekran dışı çizim yolu da mevcut. MV3 worker'ı sarmalanıyor, HTML değiştiriliyor, `update_url` kaldırılıyor. Sekme, pencere, eylem ve kimlik çağrılarının bir bölümü uygulamaya taşınıyor (`O F/mod.rs:752–771`, `S F/mod.rs:763–782`, `O E:1258–1341`, `S E:1110–1202`, `O X/shim.js:273–339,357–414,452–473`).
Mağaza betiği iki kökende `webstorePrivate` ve `management` tanımlarını kapatmayı dener. Başarısızlığı yutar. Ana çerçevede özel düğme, güvenilir tıklama ve token kullanır. Rust kökeni, kanalı, sayfadaki kimliği, etkin sekmeyi ve pencereyi sınar (`O+S app/src/page_scripts/web_store.js:2–37,290–300,390–411`, `O+S B/store_page.rs:158–205`).
Bunlar mağaza kurulumunu motor düzeyinde yasaklamaz. Kurulum isteminin bekleme testi 400 ms'de ret, 500 ms'de kabul bekler. İçe aktarma farklı bir yoldur (`O+S B/install_prompt.rs:140–152,592–598`, §3, §10).
**Alloy korunursa aşağıdaki özellikleri kapatın.**

- Profil seçilmeden yüklenen tüm üçüncü taraf MV3 paketleri, özel ve ajan pencerelerinde her türlü üçüncü taraf çalıştırma, genel `--load-extension` ve canlı CDP yüklemesi (§6, §17–18).
- Gerçek eylem desteği olmadan `activeTab` ile betik, geçici host veya yakalama, otomatik `<all_urls>`, zorunluya çevrilen isteğe bağlı izinler ve izin diyaloğu olmadan `permissions.request` (§1–4).
- Üçüncü taraf `debugger`, `management`, `nativeMessaging`, yardımcı aktarımı, `userScripts`, köprüyle OAuth token üretimi ve ayrıcalıklı konsol komutları (§7–9, §16–17, [Chrome userScripts](https://developer.chrome.com/docs/extensions/reference/api/userScripts)).
- Doğrulanmamış mağaza akışı, yerel klasör kurulumu, izinsiz içe aktarma ve otomatik güncelleme. Gerekli bir API kapalıysa paketi açık gerekçeyle reddedin (§3, §10–15).

### B — Chrome Style ve yerleşik eylem yolu, ilk prototip

[CEF mimarisine](https://chromiumembedded.github.io/cef/architecture) göre Chrome başlangıç altyapısı iki stili de destekler. Chrome Style, Chrome pencere ve UI katmanını getirir. macOS'ta OSR veya `parent_view` verilmesi Alloy'u zorlar. Mevcut GPUI alt görünümünü bu koşullarda tutarak B'ye geçilemez (`C internal/cef_types_runtime.h:39–58`, `C internal/cef_types_mac.h:151–155`, A).
Ayrı bir Chrome Style `CefWindow` içinde `cef_browser_view_create` ile profil bağlamını belirtin. Views penceresi başına en fazla bir Chrome Style BrowserView vardır. GPUI sekmelerini otomatik olarak tek Chrome sekme şeridi saymayın (`C capi/views/cef_browser_view_capi.h:111–124`, `C internal/cef_types_runtime.h:49–58`).
`GetChromeToolbarType` varsayılanı `NONE`. Önce `NORMAL` seçin, pencereye bağlandıktan sonra `GetChromeToolbar` alın. `LOCATION` ayrı seçenektir. Komut, menü, simge ve düğme görünürlüğü için sınırlı kancalar var (`C views/cef_browser_view_delegate.h:112–120,169–177`, `C views/cef_browser_view.h:84–92`, `C internal/cef_types.h:3640–3648`, `C cef_command_handler.h:52–114`).
**Başlıklarda doğrulanan işlevler.** `GetIdentifier` eklenti `tabId` değerini verir. `ShowDevTools` ve gözlemciyle yerel CDP mümkündür. Önce çekirdeğin hedef eşleme bağımlılığını kaldırmayı sınayın (`C cef_browser.h:126–131,572–598,617–626`, `O+S X/core.js:24–29`).
**Kabul bekleyen işlevler.** Gerçek sekme/pencere sorguları, toolbar popup ve `action.onClicked`, kısayol, bağlam menüsü, geçici `scripting`, izin istemi ve geri alma özgün paketle ve shimsiz sınanmalı (§1–4, `C views/cef_browser_view.h:84–100`).
Yönetim ve Web Store menü komutu tanımları, mağazanın kurulum, yayıncı doğrulama ve güncelleme zincirine kanıt sağlamaz. DevTools penceresi de eklenti paneli desteğini doğrulamaz. İki özelliği bağımsız kapılar olarak tutun (`C cef_command_ids.h:204–212,229–230`, `C cef_browser.h:572–598`, [Chrome panels](https://developer.chrome.com/docs/extensions/reference/api/devtools/panels), §10).

### C — Alloy ve dar kapsamlı CEF/Chromium yaması

Yalnız B'nin pencere kısıtı ürünü engellerse değerlendirin. Önerilen iki motor işlemi, yerleşik eylem denetleyicisine güvenilir kullanıcı olayını iletmek ve doğrulanmış paketi seçilen istek bağlamında ilk worker'dan önce yüklemektir (§1–2, §6, `C cef_browser.h:126–131`).
İlki profil, eklenti, sekme, belge ve tek kullanımlık kullanıcı eylemini motor içinde eşleştirsin. İkincisi özel/ajan bağlamını reddetsin. JS'den serbest kimlikle yetki verme, global anahtar veya ayrı bir izin veritabanı eklemeyin. Mağaza, opsiyonel izin ve DevTools desteği ayrı kalır (§3–4, §10, §17–18).
Her güvenlik sürümünde CEF/Chromium ve Rust bağlarını sabitleme, iki yamanın bağlam ve anlam kontrolü, gerekirse yeniden uyarlama, özel framework derleme, imzalama ve aşağıdaki karşılaştırma testleri gerekir. S'de 158 geçişinde mevcut bir Chromium yaması yeniden uyarlanmış (`S pins.json:2–6`, `S scripts/check_cef_patches.py:125–150,186–205`, `S docs/cef-158.md:38–44`, `S docs/release.md:458–488`).
Maliyet için tek yerel referans S'nin farklı amaçlı codec derlemesi. 18 GB RAM'li M serisinde yaklaşık 15 dk indirme, 3 saat derleme ve 140 GB kullanım bildirilmiş. Betik 200 GB boş alan ister. Eklenti yamasının insan-saat maliyeti ölçülmedi (`S docs/codecs.md:23–38`).
Güvenlik güncellemesi yama yüzünden beklemesin. Yeniden doğrulama yetişmezse eklentisiz güncel motoru yayımlayın. B, aynı onayla verilen yetkilerin Chrome'un alt kümesi olduğunu gösterirse tercih edilsin. A'daki dönüşümlere geri dönülmesin (§2–6, §14).

## Temsilî uyumluluk matrisi

Aşağıdakiler deney tasarımıdır. Paket manifesti ve sürümü sabitlenmeden destek beyanı yapılmaz. A sütunu dağıtım kararını, B sütunu geçiş koşulunu verir (§1–19, `O scripts/smoke_test.py:1046–1063`).

| Eklenti | A'da karar ve dayanak | B'de sentetik kabul deneyi |
|---|---|---|
| [Bitwarden](https://bitwarden.com/help/biometrics/) | Masaüstü bağlantısı kapalı. Yardımcı kopyalanıyor (§3, §11, §16, `O E:2387–2407`). | Sahte kasa, kilit ve doğru kökende doldurma. Benzer köken ve başka profil boş kalsın. Ayrı onaydan önce yardımcı süreci başlamasın. |
| uBlock Origin Lite | Yalnız yalıtılmış deney. İlk açılış seçimi gerçek izin sınaması sağlamaz (§3, `O E:164,193`, `S E:145`). | [DNR](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) ile engellenen ve izinli isteği sunucu sayacından ayırın. Geniş filtreleme için reddedilen host izni değişmesin. |
| [Dark Reader](https://darkreader.org/help/en/) | Site erişimi ve enjeksiyon doğrulanana dek kapalı (§2–4, `O+S X/access.rs:50–96`). | İzinli sayfada hesaplanan stil değişsin. Hariç site, başka kökenli çerçeve ve kısıtlı sayfada değişiklik olmasın. |
| [Tampermonkey](https://www.tampermonkey.net/faq.php?locale=en) | Kullanıcı betikleri kapalı (§4, §17, [userScripts](https://developer.chrome.com/docs/extensions/reference/api/userScripts)). | Zararsız işaretleyici yalnız kullanıcı betiği anahtarı açıkken ve eşleşen izinli kökende çalışsın. İptalden sonra yeni belgede çalışmasın. |
| SponsorBlock | İçerik betiği ve dış istekler deneye bağlı (§4, §6, `O E:1078–1096`). | Yerel video ve sahte bölüm yanıtıyla doğru aralığı atlayın. Kimlik ve video verisi test sunucusu dışında hiçbir yere gitmesin. |
| SingleFile | Geçici betik yetkisi genişliyorsa reddet (§2, §4, `O E:1065–1068`). | Kullanıcı eylemiyle bir HTML kaydı üretin. İzin dışı çerçeveye ve komşu sekmeye konan özel işaretler çıktıda bulunmasın. |
| [React Developer Tools](https://react.dev/learn/react-developer-tools) | Yerleşik panel kanıtlanana dek kapalı. Üçüncü tarafa debugger vermeyin (§17, §19, `C cef_browser.h:572–598`). | Yerel React sayfasında Components ve Profiler açılıp doğru hedefi izlesin. İkinci profilin bileşenleri görünmesin. |

## Otomasyon ve sürüm kapıları

1. Her satırı aynı işletim sisteminde, eşlenmiş Chromium ana sürümünde referans Chrome ve aday motorla tekrarlayın. Paket kimliği, sürüm, SHA-256, özgün/etkin manifest, motor pini, onay ve retleri kaydedin (§2–4, §10).
2. Tek kullanımlık macOS hesabı, boş Keychain, iki ayrı kalıcı profil, ajan profili ve gizli bağlam kurun. Gerçek hesap, parola, yardımcı veya kullanıcı dizini kullanmayın. İmzalı S için yalnız `HOME` değiştirmek yetmez (§12, §16–18).
3. Testin yönettiği iki HTTPS kökeni, çerçeve, sahte OAuth ve yerel yardımcı kullanın. Dış trafiği varsayılan kapatın. Her profile farklı işaret koyun. Worker başlangıcı, içerik betiği, ağ, menü ve disk etkilerini ilk gezinmeden önce kayda alın (§4–9, §16).
4. Tıklama öncesi, ret, tıklama sonrası, aynı köken, farklı köken, geri dönüş, sekme kapanışı ve bekleyen yakalama sırasını sınayın. Özel/ajan ve üyeliği olmayan profilde soğuk başlangıçtan itibaren sıfır üçüncü taraf etkinliği arayın (§1, §6, §18).
5. Yalıtılmış test eklentileriyle hatalı gönderen, çerçeve, eski belge, yanlış mağaza kimliği ve bekleyen IPC yanıtını sınayın. Başarısız işlemde hiçbir ayrıcalıklı yan etki veya başka alıcıya yanıt oluşmasın (§5, §7–9, A).
6. Yapay paketlerle eksik yayıncı kanıtı, yanlış kimlik, aynı sürümde değişen JS, bozuk kayıt, yol ve boyut ihlali, kapsam artışı, geri sürüm, disk hatası ve yarım kaldırmayı sınayın. Yeniden başlatmada yalnız son doğrulanmış durum kabul edilsin (§10–15).
7. İmzalı ve ad-hoc paketleri ayrı çalıştırın. Üretimde dış CDP dinleyicisi ve yetkisiz yükleme sıfır olsun. Başarı ölçütü her adımda `aday yetkileri ⊆ aynı onayla Chrome yetkileri`. Eksik işlevi uyumsuz, fazla yetkiyi sürüm engeli olarak kaydedin (§1–4, §17).

## Lisans ve köken — beş satırlık çapraz kontrol

1. G paketi çalışma alanından `MIT OR Apache-2.0` devralır (`G crates/gpui-cef/Cargo.toml:1–7`, `G Cargo.toml:5–9`).
2. Başlıklar `Copyright (c) 2026 gpui-cef contributors` ve `Apache License, Version 2.0, January 2004` (`G LICENSE-MIT:1–3`, `G LICENSE-APACHE:2–4`).
3. O ve S kökeni açıkça bokuweb/gpui-cef olarak belirtir. Bu beyan G'nin incelenen HEAD'inin başlangıç revizyonu olduğunu göstermez (`O README.md:8,390–392`, `S README.md:8,379–381`).
4. Her iki depodaki `licenses/gpui-cef/LICENSE-MIT` ve `licenses/gpui-cef/LICENSE-APACHE` kopyaları G ile aynı SHA-1 özetlerini verir (`G 6b6a1d0`, `O 5e0e2dd`, `S a57ba17`).
5. O ve S içindeki crate `GPL-3.0-only` devralır. Üç `lib.rs` başlangıcında modül belgesi var. Köken bildirimi sonradan eklenen kod için çift lisans kanıtı sağlamaz (`O+S crates/gpui-cef/Cargo.toml:1–6`, `O+S Cargo.toml:17`, `G/O/S crates/gpui-cef/src/lib.rs:1–5`).
