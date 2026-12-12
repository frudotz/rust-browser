# Mimari seçim deneyi
INFERRED · 13.12.2026 · [motor kanıtı](06-engine-capability-matrix.md) ve [güvenlik](08-threat-model.md). Puanlar ürün bütününü kapsayan sıralı uzman tahminleri. 5 daha iyi, maliyette 5 daha az yük. Performans sütunu tamamen HYPOTHESIS. Sayısal farklar kesinlik ölçmez.

|Aday|Web|Güvenlik|Perf?|Maliyet|Ajan|Platform|Toplam /5|Gerekçe|
|---|---:|---:|---:|---:|---:|---:|---:|---|
|A CEF + fetch + gerektiğinde Chromium ajan|5|4|3|3|5|4|4.00|Tek motor ailesi, API ve dağıtım kontrolü. İki runtime aynı anda açılırsa taban maliyeti artar|
|B A + hafif motor|4|2|4|2|4|3|3.10|Statik işlerde marjinal kazanç belirsiz, iki güvenlik takvimi|
|C Chromium fork|5|3|4|1|5|2|3.35|En derin scheduler erişimi, tek ekip patch SLA riski|
|D Servo-first + Chromium|2|1|4|1|3|2|2.05|Çift yükleme ve sandbox engeli|
|E yalnız ajanla başla|3|4|4|5|5|4|4.15|Masaüstü eksik, en erken yanlışlanabilir protokol ve izolasyon|
|F sistem WebView / harici tarayıcı|3|3|3|4|3|4|3.30|OS bakım avantajı, değişken yetenekler ve sürüm sapması|

Ağırlıklar sırayla 20/20/15/20/15/10. E bir teslim sırası, A bir hedef mimari. E içinde yalnız uygulamanın başlattığı geçici Chromium ve kısıtlı fetch kullan. F'nin yönetilen harici Chromium alt seçeneği ajan için düşük ilk maliyetli. Sistem WebView masaüstü yedeği, kullanıcı profilinin CDP'ye açılması kapsam dışı. B/D açık web için veto. A ve E de izolasyon, dağıtım ve güncelleme kanıtına kadar koşullu. C yalnız kalıcı upstream ekibiyle yeniden değerlendirilir.

Duyarlılık için [hesap](../../benchmarks/score.py). Web'e maliyetten 10 puan kaydırınca A öne geçer. E'nin performans tahmini bir puan düşerse A ile eşitlenir. Ajan uyumluluğu CEF üzerinde CDP yöntemleri kırılırsa yeniden puanlanır. Ürün önceliği tek sayıyla seçilmez.

## Süreç ve veri sözleşmesi
```mermaid
flowchart LR
 UI[Native shell] --> G
 CLI[CLI / SDK / MCP stdio] --> G[Yerel policy broker]
 G --> S[Oturum yöneticisi]
 S --> Q[Bütçe ve sıra]
 Q --> W[Kimliksiz fetch işçisi]
 Q --> C[Oturuma özel Chromium browser]
 C --> R[Sandbox renderer / GPU / utility]
 W --> X[Sınırlandırılmış extractor]
 C --> X
 X --> G
 S --> D[Profil kasası ve maskeli günlük]
```
Broker UI'den bağımsız, son kira ve görev bittikten 60 sn sonra kapanır. IPC sürümlü uzunluk sınırlı çerçeve, çağrı başına request_id, session_id, document_epoch, monoton deadline, capability ve cancel kimliği. Capability sunucu tarafında doğrulanır. UI aynı denetime tabi. Browser process ham CDP'yi kendi pipe'ında tutar. Renderer ve ağ hizmetlerini Chromium yönetir. CEF child ve ana uygulama aynı mesaj döngüsü gerektirirse UI sahipliği platform thread'inde kalır. Ajanlar kişisel CEF örneğine bağlanmaz.

|Arabirim|Önkoşul ve çıkış|Hata / yaşam döngüsü|
|---|---|---|
|discover / health|adapter, build, supported ops, policy revision, son heartbeat|uyumsuz sürüm Unsupported, üç kaçırılmış heartbeat sonrası yeni kabul yok|
|create / close|tek sahip ve depolama kökü, lease|New → Ready → Busy → Closing → Closed. Crash → Quarantine, eski lease geçersiz|
|navigate / network|hedef, tür, timeout → son URL, redirect zinciri, belge sürümü|policy her adımda. Yarım yükleme Partial, çıkış doğrulanamıyorsa Denied|
|snapshot / extract|belge, frame, cursor, bütçe → içerik, kaynak, hash, devam|epoch değişince Stale. Fetch'te AX Unsupported|
|input / downloads|onaylı hedef, taze ref, tek kullanımlık eylem → alındı veya karantina kimliği|belirsiz teslim UNKNOWN_EFFECT. Otomatik retry yok|
|metrics / cancel|oturum sayacı, kapsam ve ölçüm zamanı / idempotent iptal|buffer dolunca üreticiyi beklet, deadline → Timeout ve child sonlandırma|

Ortak asgari işlem discover, create, close, cancel, health ve sınırlandırılmış belge okuma. JS, navigasyon, input, AX ve canlı ağ opsiyonel. Sessiz düşürme yok. Fetch yalnız açıkça statik ve kimliksiz belgeler. JS kabuğu, eksik zorunlu alan, challenge veya farklı MIME durumunda sonuç partial. Terfi kararı yeni politika kontrolü ve gerekirse insan onayı gerektirir. Aynı veri zaten eldeyse yerelde tekrar işle. GET tekrarının bile etkisi olabilir. Çerez, IndexedDB, service worker ve localStorage motorlar arasında taşınmaz. Oturum gerektiren iş aynı motorda kalır. Geçiş yeni oturum ve gerekirse yeni kullanıcı girişi demektir.

## İnceleme sonrası düzeltme
[Reviewer](independent-review.md) eşitlik noktasını maliyetten uyumluluğa 3,75 yüzde puan olarak hesapladı. F1 ajan için sürümü onaylı, sistem yöneticisinin güncel tuttuğu harici Chromium, F2 masaüstü için WKWebView/WebView2. F1'de broker her açılışta sürüm tabanı, imza ve profil ayrımını kontrol etmeli. E + F1 ilk deney. A ve F2 masaüstünde aynı kabul testlerini geçmeden seçilmez. Handoff aynı ajan tarayıcısında görünür kontrol devri olmalı. Belirsiz eylemde tek kod UNKNOWN_EFFECT, işlem kimliği incelemeye kilitlenir.
