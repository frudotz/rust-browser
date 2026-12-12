# 11 · Masaüstü deneyimi ve tasarım sistemi

**Faz 0 · 13 Aralık 2026, İstanbul.** Tüm linklerin erişim tarihi aynıdır. **HYPOTHESIS** İlk masaüstü denemesinde tek güvenilir web yüzeyi, sistem yazı tipi, sabit üst şerit ve kapatılabilir yan paneller öneriyorum. Faz 1 başsız çalışıyorsa onay arayüzü bulunmadığında yeni izin verilmez. Bu ekranlar Faz 2 ve sonrasının taslaklarıdır. Marka kararı yok.

[Beş statik ekran](../../design/index.html) yerel açılır. Yalnızca üstteki gezinme bağlantıları çalışır. Tüm adresler, yetkiler, süreçler ve ölçüler sentetiktir. [Tasarım değişkenleri](../../design/tokens.css) herhangi bir motor bağımlılığı içermez.

## Etkileşim araştırması

**VERIFIED** İlk iki sütun üretici belgelerine dayanır. Belgeler sürümsüzdür. **INFERRED** Son sütun tasarım önerisidir. Rakiplerde performans veya kullanılabilirlik testi yapılmadı.

| Kaynak | Belgelenen desen | Buradaki karşılığı |
|---|---|---|
| [Arc geçiş rehberi](https://resources.arc.net/hc/en-us/articles/44413577819159-Arc-Sunset-Frequently-Asked-Questions) | Spaces ve kenar çubuğu geçişi | Çalışma alanı sekmeleri gruplar. Profil veri sınırını belirler. İki ad ayrı gösterilir. Tarihsel referans. |
| [Zen](https://docs.zen-browser.app/user-manual/compact-mode) | Araç çubuklarını gizleyen kompakt mod | Yan paneller kapanabilir. Ajan çalışırken üst kontrol şeridi görünür kalır. |
| [Safari 17+](https://support.apple.com/en-ie/105100) | Profil adı, simgesi ve rengi, ayrı site verileri | Profil adını metinle göster. Geçici profil için kalıcı uyarı kullan. |
| [Chrome](https://support.google.com/chrome/answer/2391819) | Sekme grupları ve önizleme | İkinci aşamada yatay sekmeler. Önizlemeyi klavyeyle de sun. |
| [Zed](https://zed.dev/docs/command-palette) | Aranabilir komut paleti | Komutlar menülerle aynı izin denetiminden geçer. Palet onay veremez. |
| [DevTools](https://developer.chrome.com/docs/devtools/network/overview/) | İstek süzme ve sıralama | Yetkili oturum içindeki hatadan isteğe in. |
| [Polypane](https://polypane.app/docs/customizing-polypane/) ve [Sizzy](https://sizzy.co/compare/chrome-devtools) | Eşzamanlı görünüm ve girdi | İleride yan yana karşılaştırma düşünülebilir. Girdi veya oturum verisi profiller arasında çoğaltılmaz. |

## Bilgi mimarisi ve kullanıcı yolculukları · HYPOTHESIS

1. **Gezinme.** Deniz, kişisel profilde iki vapur saatini karşılaştırır. Adres alanına gider → yeni sekme açar → önceki sekmeye döner → favoriye ekler. Solda sekmeler ve kitaplık (geçmiş, favoriler, indirilenler), üstte geri, ileri, yenile, tam adres, site izinleri ve profil bulunur. TLS hatası gezinmeyi keser, güvenli dönüş sunar. Çökme sonrası kullanıcı sekmeleri seçerek geri yükler. Form gönderimi ve ajan işlemi tekrarlanmaz.
2. **Ajan alanı.** Ece, geçici profilde A7’ye yalnızca yüklü tabloyu okutur → sağda kapsamı ve kalan süreyi inceler → sonuç eksikse devam veya iptal seçer. Her ajan sekmesinde kimlik yazılıdır. Durdur yeni eylemleri askıya alır. İptal görevi bitirir ve izinleri geri çeker. Devral ajanı askıya alır, bekleyen eylemleri geçersiz kılar ve aynı geçici sekmeyi insana verir. Başlamış ağ işlemleri geri alınmış sayılmaz. Denetim kaydında zaman, kimlik, kapsam, sonuç ve gerekçe görünür.
3. **Onay.** Yeni gönderim → ajan bekler → güvenilir uygulama penceresi istemciyi, ajanı, profili, hedefi, yöntemi, gönderilecek veriyi ve süreyi gösterir → bir kez gönder veya reddet → maskeli kayıt. İlk odak Reddet. Tab içeride döner, Esc, pencere kapatma ve süre aşımı reddeder. Sonra odak çağırana döner. Veri, hedef, sekme veya oturum değişirse onay düşer. Web yüzeyi modalı örtemez ve klavye girdisi alamaz. [W3C modal deseni](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/).
4. **Kaynaklar ve ağ.** Sistem uzmanı Ali, bütçe uyarısından oturumu açar → süreç, motor, sekme ve ajan kapsamlarını karşılaştırır → ağda alan adı, yöntem ve durumla süzer → süre ve baytları inceler → gerekirse görevi durdurur. Profil dışı ayrıntılar gizli. Varsayılan kayıt sorgu, gövde, çerez ve yetki başlığı içermez. İstek yok, kayıt kapalı, veri yok ve yetki reddi ayrı durumlardır. Kuyrukta sıra, bekleme nedeni ve iptal görünür.
5. **Ayarlar.** Etkin profili doğrula → görünüm, dil, izinler, ajan erişimi, veri silme veya bütçe seç → kapsamı gör → uygula. Telemetri kapalı başlar. Yetki geri çekildiğinde ilgili ajan durur. Yatay sekme ve çalışma alanı seçimi sonraki aşamadır.

RAM ölçüm tanımı platformla gösterilir. CPU tek çekirdeğe göre yüzde, ağ iki yönde KiB/s. Örnekleme penceresi ve son güncelleme yazılır. Paylaşılan süreçten türetilen dağılımlar tahmin olarak etiketlenir. Örtüşen satırlar toplanmaz. Eşik ile OS tarafından uygulanan sınır ayrı yazılır. Form, etkin medya ve indirme koruması otomatik dondurmadan önce kontrol edilir.

## Bileşen envanteri ve durumlar · HYPOTHESIS

| Bileşen | Davranış ve hata |
|---|---|
| Adres alanı ve izin menüsü | Odakta tam URL, düzenleme sırasında IME ön metni korunur. Hatalı adres metinle açıklanır. |
| Sekme listesi, panel ayırıcı | Seçimde sol çizgi ve kalın metin. Dar pencerede önce sağ, sonra sol panel kapanır. Klavyeden geri açılır. |
| Ajan şeridi ve eylemler | Çalışıyor, bekliyor, durdu, iptal edildi ve bağlantı bilinmiyor ayrı metinlerdir. Yanıt gelmeden durdu gösterilmez. |
| Onay kartı ve bildirim | Tek kullanımlık onay, odak sınırı, görünür geri sayım. Ekran okuyucu yalnızca anlamlı durum geçişlerini duyurur. |
| Ölçüm tablosu, filtre ve ayar seçici | Sıralama yönü, birim, veri kaynağı ve boş durum okunur. Ölçüm akışı duraklatılabilir. |

4/8 px taban, 12/16/24/32 px aralık, 8 px köşe, hedef alan en az 32 × 32 mantıksal piksel. Sistem fontu 15 px, teknik metin 14 px. Normal metin ink, ikincil muted, üzerine gelince hover, odakta dışarıdan 2 px aralıklı 2 px accent halka. Devre dışı eylem muted ve açıklamalı, hata error ve metin, başarı ok ve metin. Yüksek kontrastta sistem renklerini koru. Bulanıklık ve geçiş varsayılan kapalı. Hareket azaltıldığında geçiş yok.

**MEASURED** [Ham CSV](../../design/contrast.csv) için kökten `python3 design/contrast.py` çalıştırıldı. İki temada üç zemin üzerinde 30 metin çifti en az 5,928:1 ve altı kontrol kenarı en az 3,966:1. Altı dekoratif çizgi muaf tutuldu. #343A45 ile #1D2027 yalnızca 1,426:1 verdi. Kontrol sınırında edge kullanılmalı. [WCAG 2.2 kontrast ölçütü](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum) tasarım referansıdır. Bu hesap ekran veya tam erişilebilirlik testi değildir.

## UI kod kanıtı · VERIFIED

[Kaynak indeksi](../../design/evidence.json) tam SHA, dosya URL’si, satır numarası ve kısa eşleşmeleri içerir. [Yenileme betiği](../../design/evidence.py) güncel HEAD okur. Eski ölçümü korumak için çıktıyı farklı dosyaya yazın. Sürümler manifest değerleridir. Dağıtım lisansı, transitif bağımlılıklar ve yayın kararlılığı bu örneklemle doğrulanamaz.

| Aday / SHA | Doğrudan kanıt | INFERRED karar |
|---|---|---|
| GPUI 5a8fc770 | Apache-2.0, AccessKit bağımlılıkları, input.rs içinde marked_text_range | İlk deneme. IME ve erişilebilirlik köprüsü ayrıca sınanmalı. |
| gpui-kit c21e755c | crates/component 0.13.0 Apache-2.0 | Bileşen referansı. GPUI ile eş sürüm derlemesi bekliyor. |
| Iced 1778a675 | MIT, 0.15.0-dev, widget/src/text_input.rs içinde TextInput | Yedek deneme. Geliştirme dalını dağıtıma sabitleme. |
| Slint 608f0cca | 1.20.0, preedit seçimi. GPL-3.0-only veya Slint Royalty-free 2.0 veya Slint Software 4.0 | Dağıtım koşulları seçilmeden ekleme. |
| egui 8eb1d277 | MIT veya Apache-2.0, TextEdit içinde AccessKit ve IME ön metni | Tanılama yüzeyi adayı. Boşta çizim maliyetini ölç. |

Inter 353b61b9 ve JetBrains Mono 19371302 için SIL OFL 1.1, Lucide bc3f4017 için ISC ve listelenen ikonlarda MIT bildirimi görüldü. Paketleme öncesi ilgili telif ve lisans metinlerini koru. Taslak sistem fontlarını ve Unicode karakterlerini kullanır. Harici font veya ikon paketi içermez.

## Platform ve kabul kapısı · HYPOTHESIS / NOT RUN

- macOS arm64 üzerinde ⌘L/T/W, VoiceOver ve Retina, Windows x64 üzerinde Ctrl+L/T/W, NVDA, yüksek kontrast ve %125/%150 ölçek denenecek. F6 bölgeler arasında, Shift+F6 ters yönde hareket eder. Linux Wayland ve X11 ayrı doğrulanır.
- Her hedef OS’de web → adres → onay → web döngüsünü 20 kez uygula. Sıfır odak kaybı, modal arkasına sıfır girdi, ekran okuyucuda isim, rol, durum ve okuma sırası doğru olmalı. CEF alt pencere ve OSR ayrı ölçülür.
- Türkçe İ/ı, İngilizce, Japonca IME işaretli metin ve emoji ile 20 düzenlemede sıfır kayıp ve çift gönderim. %200 büyütmede kritik eylem veya hedef kırpılmaz.
- Beşer günlük kullanıcı ve operatör ile ilk iki yolculukta grup başına en az 4/5 yardımsız tamamlama, tüm operatörlerde 5 saniye içinde Durdur’u bulma ve sıfır yanlış onay. Yanlış profil veya yetkisiz işlem sürümü durdurur.
- Efekt maliyeti için aynı cihaz ve sabit içerikte efekt kapalı, yalnız bulanıklık ve yalnız geçiş koşullarını rastgele sırada beşer kez 60 saniye boşta ve 60 saniye panel açıp kapatarak karşılaştır. CPU, GPU, bellek ve p95 kare süresini kaydet. Görsel önizleme, kullanıcı testi, yerel derleme, CEF birleşimi ve bu performans deneyleri yapılmadı.
