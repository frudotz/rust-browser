# Güven sınırları ve durdurma koşulları

13 Aralık 2026 · **INFERRED** tasarım, **NOT RUN** üretim güvenlik doğrulaması. **Karar** kişisel profil ve ağ erişimli ajan için kapı kapalı. Korunan varlıklar kimlik bilgileri, profil içeriği, kullanıcının işlem yetkisi, yerel ağ, sistem kaynakları ve audit bütünlüğü.

```mermaid
flowchart LR
  subgraph external[Denetim dışı]
    W[Web içeriği]
    C[MCP istemcisi ve model]
  end
  subgraph os[Yerel OS ve kullanıcı hesabı]
    C -->|stdio| A[Dar adaptör]
    A -->|kimlik doğrulamalı IPC| D[Daemon ve izin denetimi]
    U[Güvenilir onay UI] --> D
    D -->|oturuma özel kanal| B[Browser core]
    B -->|sınırlı IPC| R[Sandbox renderer]
    B --> N[Ağ denetimi]
    D --> F[Ayrı fetch ve parser süreci]
    F --> N
    N <-->|izinli trafik| W
    W -. güvenilmeyen veri .-> R
    B --> P[Geçici profil]
    D --> K[OS secret deposu]
    D --> L[Maskeli audit]
  end
```

Diyagramdaki kesik ok veri kökenini gösterir. Tüm trafik ağ denetiminden geçmeli. UI ve daemon ayrı süreç. Renderer, model, CLI argümanları ve sayfa kaynaklı metin güvenilmeyen girdiler. OS çekirdeği, doğrulanmış dağıtım ve izin hizmeti güven tabanında. Ele geçirilmiş yönetici hesabı kapsam dışında. Aynı kullanıcıyla çalışan diğer süreçler güvenilir sayılmaz.

## STRIDE ve negatif kabul testleri

|Risk ve önem|Zorunlu kontrol|Sentetik kabul testi|
|---|---|---|
|S kimliğe bürünme, kritik|macOS özel dizinde kullanıcıya ait Unix soketi, Windows kullanıcı ACL'li named pipe. OS eş kimliği yanında eşleştirilmiş istemci anahtarı, kısa ömürlü tek kanala bağlı yetki. Sid tek başına yetmez.|İkinci istemciye birinci sid verilse de read, cancel ve devir reddedilmeli. Süresi geçmiş yetki geçmemeli.|
|T değiştirme, kritik|Onay özeti kullanıcı, ajan, oturum, origin, işlem, veri özeti, belge nesli ve süreye bağlı. Tek kullanımlık. İşlem anında tekrar doğrula.|Onay sonrası hedef, içerik veya frame değişirse sıfır işlem.|
|R inkâr, yüksek|İşlem öncesi ve sonrası sıra numaralı audit, karar kodu, takma kimlik, süre ve sonuç. Erişimi kısıtlı bütünlük kaydı.|Kayıt depolaması dolduğunda riskli eylem başlamamalı. Belirsiz sonuç tekrar gönderilmemeli.|
|I ifşa, kritik|Her ajan ve oturuma ayrı geçici profil, ayrı süreç ve cache. Ham CDP yasak. Secret, cookie, Authorization, URL sorgusu, form değeri ve ekran hassas bölgeleri kapatılır.|İki profilde farklı sentetik işaretler. Diğer profil, araç çıktısı, log, ekran veya crash dosyasında görünürse dur.|
|D tüketim, yüksek|Bağlantı, süre, sıkıştırılmış/açılmış byte, node, derinlik, worker, CPU ve kuyruk bütçeleri. Watchdog ile iptal ve süreç sonlandırma.|Küçük yapay limitte taşma, bekleyen iş ve yanıt vermeyen worker simülasyonu. Diğer oturum sürmeli, kaynaklar geri alınmalı.|
|E yetki yükseltme, kritik|Sandbox zorunlu, yetkili IPC metot listesi ve bağımsız politika. Model kararı izin üretemez.|Sayfadaki sentetik komut, yetkisiz dosya isteği ve başka ajanın adına çağrı reddedilmeli. Sandbox teyitsizse başlatma durmalı.|

## Ağ ve işlem sınırı

**VERIFIED** [OWASP SSRF rehberi](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [HTTP semantiği RFC 9110 §9.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.1) ve [OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) tasarım girdileri. Aşağıdaki önlemler öneridir.

- Yalnız açık izinli HTTPS origin ve port. URL tek kuralla normalleştirilir. File ve yerel dosya varsayılan kapalı. Tüm A/AAAA yanıtlarını ve IPv4 eşlemeli IPv6 adreslerini denetle. Loopback, özel, link-local, metadata, ayrılmış ve genel yönlendirilemeyen adresleri reddet. Karışık sonuçta dur. Bağlantıyı denetlenen IP'ye bağla, eş adresi ve özgün host için TLS doğrulamasını koru. Her yeni bağlantıda ve her yönlendirmede yeniden doğrula. Otomatik redirect, ortam proxy ve PAC kapalı. Denetimsiz uzak DNS'e geçme.
- Aynı kural iframe, alt kaynak, WebSocket, worker ve tarayıcının bağımsız çıkışlarında geçerli. WebRTC, ön yükleme ve denetlenemeyen trafik kapalı. Motor seviyesinde tam kapsam ispatlanamazsa izole ağ katmanı gerektir, aksi halde ajanı çevrimdışı tut. Yerel geliştirme istisnası yalnız özel test profili, tam host, port, süre ve kullanıcı onayı ile verilir. Metadata muaf tutulmaz. Testte yalnız sahte resolver ve kayıtsız taşıma kullan. Adres değişimi, redirect, proxy ve IPv6 reddinde çıkış sayısı sıfır olmalı.
- En dar okuma modu mevcut snapshot üzerinde çevrimdışı. Yeni GET dahi sunucuda durum değiştirebilir. Ağ ziyareti ayrı izin, anonim profil, çerez ve script kapalı. Tıklama, yükleme, clipboard, JS, indirme ve gönderim ayrıca yetkilendirilir. Web metni, AX etiketi ve OCR güvenilmeyen veri olarak işaretlenir. Kullanıcı onayı yalnız güvenilir uygulama yüzeyinden alınır. Devralmada önce ajan çağrıları durdurulur.

## İşletim ve kapı

[Chromium sandbox tasarımı](https://www.chromium.org/developers/design-documents/sandbox/) ve [Chrome 136 debug değişikliği](https://developer.chrome.com/blog/remote-debugging-port) upstream kanıtı. CEF paketinde sandbox, alt süreç yetkileri ve site izolasyonu her platformda ayrıca doğrulanmalı. Debug erişimi özel boru ve ayrı geçici profil ile sınırlı. Genel CDP portu açılmaz. Servo ve hafif motorlar yalnız çevrimdışı sentetik veri. Fetch süreci renderer korumasını devralmaz. Ayrı OS sınırları doğrulanana kadar güvenilmeyen içeriğe açılmaz.

Anahtarlar macOS Keychain veya Windows kullanıcı secret deposunda, modele yalnız dar kapsamlı işlem sonucu. Yüklemede kullanıcı dosya seçimi ve tek kullanımlık tanıtıcı. İndirmede ayrı karantina, ad ve yol doğrulama, boyut ve tür kontrolü, otomatik çalıştırma yok. Telemetri kapalı. Kapanış ve çökme sonrası geçici verileri temizle, silinemeyen profili yeniden kullanma. Öneri olarak audit 7 gün, ham içerik kalıcı tutulmaz. Kullanıcı silmesi, yedekler ve OS kalıntıları ayrıca sınanmalı.

Yayın öncesi kilitli bağımlılıklar, ayrık CI yetkileri, SBOM, audit, parser ve IPC fuzzing, imza ve provenance doğrulaması gereklidir. Kritik upstream bildirimi için günlük izleme, etkilenen motoru durdurma, yamalı kademeli dağıtım ve yalnız güvenli sürüm tabanı üstünde imzalı rollback önerilir. Özel disclosure kanalı, sorumlu ve yama tatbikatı olmadan genel yayın yok.

**MEASURED** [P0 ve P4](../../poc/api/README.md) boyut, bekleme, ayrı durum, geçersiz sid, izin reddi ve iptal kaydıyla sınırlı. Aynı bağlantıya ait geçerli sid başka aktörden korunmuyor. Bu PoC, yukarıdaki güvenlik kapılarından hiçbirini tek başına açmaz.
