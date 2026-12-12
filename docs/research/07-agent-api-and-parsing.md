# Ajan sözleşmesi ve veri çıkarma

13 Aralık 2026 · Kaynak erişim tarihi bu bölümün tamamı için geçerli. Sürümsüz web belgeleri değişebilir. **VERIFIED** yayımlanan bağlantı biçimi, **MEASURED** yalnız yerel deney. Aşağıdaki API **HYPOTHESIS**, üretim taahhüdü yok.

## İstemci matrisi

|İstemci|Kanıt ve hedef|Fiilî durum|
|---|---|---|
|[Codex](https://developers.openai.com/codex/mcp)|Yerel `codex mcp add --help` 0.177.3 stdio ve Streamable HTTP seçeneklerini gösteriyor.|**MEASURED** [P4](../../poc/api/client.py) izole app-server ile araç keşfi 5/5. Model veya Codex üzerinden araç çağrısı NOT RUN.|
|[Claude Code](https://code.claude.com/docs/en/mcp)|Belgede yerel stdio ve uzak HTTP kurulumları var.|Yalnız belge, uygulama ve CLI NOT RUN.|
|[Google Antigravity](https://antigravity.google/docs/mcp/)|SDK içinde stdio, SSE ve HTTP açıklanıyor. Önce stdio.|Kurulu IDE/CLI sürümünün SDK ile eşliği ve smoke NOT RUN.|
|[OpenCode](https://opencode.ai/docs/mcp-servers)|Yerel komut stdio sunucusu başlatıyor. Araç şemalarının da bağlam maliyeti var.|Proje ayarı ve bağlantı NOT RUN.|
|[Anafor v0.10.0, a7ef808](https://github.com/frudotz/anafor-mcp/releases/tag/v0.10.0)|[Sunucu ve worker mimarisi](https://github.com/frudotz/anafor-mcp) doğrulandı. Genel MCP istemci yeteneği belirsiz.|Öneri, izinli worker'ın aynı CLI JSON veya stdio adaptörünü çağırması. Doğrudan istemci desteği ve smoke NOT RUN.|

Yerel araçlar model veya abonelik istememeli. İstemcinin model erişimi, ekip yönetimi, ücret ve kotaları kendi sözleşmesinde kalır. Hesap uygunluğu ve plan bazında kullanım hakları doğrulanmadı. Ücretli çağrı, hesap paylaşımı, kota aktarımı ya da tasarrufu varsayılmadı. Genişletme kabulü her sürümde keşif, izinli okuma, ret, iptal, kapanış ve log sızıntısı kontrolü.

## Taşıma ve işlem modeli

[2025-11-25 stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) deney sürümü. initialize ile sürüm ve capability pazarlığı, initialized, tools/list ve tools/call. Ortak sürüm yoksa dur. stdout yalnız satır başına tek UTF-8 JSON-RPC mesajı, stderr maskeli. [rmcp-v3.13.0 c0bce99](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.13.0) aday, [stdio kaynak kodu](https://github.com/modelcontextprotocol/rust-sdk/blob/main/crates/rmcp/src/transport/io.rs) pipe yolunu da belgeliyor. Rust eşliği NOT RUN. CLI `browser read --json` ve yerel SDK aynı tipli çağrıyı kimliği doğrulanmış IPC üzerinden UI'dan bağımsız daemon'a iletir. Sırlar argv veya model parametresi olmaz. Streamable HTTP ilk fazda kapalı.

**Önerilen v1.** Ek alanlar yasak. Her istek benzersiz request_id, create dışındakiler sid taşır. Kimlik ve izinler kanaldan gelir. Tüm sonuçlarda request_id, engine, sürüm, status, data veya error, truncated, next ve audit_id bulunur. İstemci süresi sunucu tavanını kısaltabilir. Biçim hatası JSON-RPC -32602, araç hatası isError ve sabit kod. Ortak kodlar DENIED, TIMEOUT, UNSUPPORTED, QUOTA, STALE, CANCELLED, ENGINE_DOWN. Yetenek dışı işlem sessizce başka işleme çevrilmez.

|Araç|Ek girdi → çıktı|İzin|Tavan sn|Özel hata|
|---|---|---|---:|---|
|session_create|mode enum, origins string[], budget uint → sid, capabilities, expires|create|5|LIMIT|
|session_close|yok → closed bool|owner|5|CLEANUP_PENDING|
|navigate|url HTTPS, requires string[] → final_origin, doc, completeness|visit|15|BLOCKED_DEST|
|read|doc, format enum, cursor? → blocks[]|read|3|INCOMPLETE|
|extract|doc, fields string[], required string[] → values, missing[]|read|5|SCHEMA_MISS|
|snapshot|doc, kind DOM/AX, frame? → version, nodes[]|read|4|FRAME_DENIED|
|diff|base, target → added, changed, removed|read|2|BASE_EXPIRED|
|click|version, ref, action_id → outcome|interact|5|UNKNOWN_EFFECT|
|fill|version, ref, value_handle, action_id → changed bool|write|5|SENSITIVE|
|screenshot|doc, rect? → masked_blob_id|capture|5|MASK_FAILED|
|network_inspect|cursor?, filter enum → events[]|net_meta|3|OVERFLOW|
|metrics|window_ms uint → CPU, tree_bytes, age|observe|2|UNAVAILABLE|
|cancel|target_request → state|owner|2|ALREADY_DONE|
|handoff|target, scope, ttl_s → lease_id|human|30|EXPIRED|

İptalde [notifications/cancelled](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation) aynı bağlantıda etkin istekle eşleşir. initialize iptal edilmez. Tasks uzantısı kapsam dışı. Kuyruk ve ağ işi bırakılır, çalışan eylemin etkisi belirlenemezse UNKNOWN_EFFECT kaydedilir. Canlı ilerleme yalnız müzakere edilmiş progress token ile. Yavaş tüketicide olay kuyruğu sınırlandırılır, kayıp bildirilir. Ayrı izne bağlı sınırlı JS ilk sürümde kapalı. Handoff tek sahipli, kullanıcı kapsam ve süreyi onaylayınca ajan durur, dönüşte eski referanslar geçersizdir.

**CDP** Chromium yerel protokolü yalnız motor içinde. Proxy yöntem ve hedef filtresi gerektirir, genel port açılmaz. Kısmi emülasyonda yalnız sınanmış domain/yöntemler duyurulur. [Playwright connectOverCDP](https://playwright.dev/docs/api/class-browsertype#browser-type-connect-over-cdp) bağlantısında işlev farkı bildiriyor. Frame, event sırası, indirme ve kapanış testleri geçmeden Playwright uyumu ilan edilmez.

## Okuma yolu

1. Yetkili statik istekte Tokio + [reqwest 0.13.5](https://docs.rs/reqwest/0.13.5/reqwest/redirect/struct.Policy.html) + rustls adayı. Otomatik redirect ve ortam proxy'si kapalı. [Ağ geçidi](08-threat-model.md) her hedefi denetler. Durum, MIME, byte ve süre doğrulanır. BOM, HTTP ve HTML charset beyanları ile kodlama seçilir, kayıplı dönüşüm işaretlenir. [scraper 0.29](https://docs.rs/scraper/0.29.0/scraper/) ve html5ever ile sınırlı ağaç önerisi. JS, layout, AX, oturum veya kullanıcı girdisi gerekiyorsa doğrudan yetkili tam motor.
2. Kaynak, başlık yolu, satır/sütun ilişkisi, fiyat, tarih, dipnot, kod, uyarı ve çözülmüş güvenli linkler tek ara yapıdan metin, Markdown, JSON veya tabloya üretilir. Tekrarlanan menüler konumları korunarak katlanır. Makale filtresi opsiyonel. Ham HTML dönüşü ayrı izinli ve maskeli. Web verisi güvenilmeyen içeriktir. OCR sonraki faz, belirsiz alan açıkça işaretlenir.
3. Zorunlu alanlar, tipler, beklenen adet ve boş JS kabuğu kontrol edilir. HTTP 200 tek başına başarı sayılmaz. Eksikte INCOMPLETE ve missing[] döner. Sadece önceden izinli, anonim ve tekrarı güvenli okuma bir kez tam motorda yeniden yüklenebilir. İkinci maliyet kayda girer. Profil, cookie, localStorage ve IndexedDB taşınmaz. Oturum gerekirse kullanıcı yeniden yetkilendirir. Form ve tıklama otomatik tekrarlanmaz.
4. Sunucu ref tablosu oturum, motor, belge nesli, frame ve canlı node kimliğine bağlıdır. DOM ve AX ayrı sürümlenir. Açık shadow root yolu korunur. Kapalı kök veya yetkisiz frame için eksik kapsam döner. Değişen düğüme eski ref uygulanmaz. Delta tabanı düşmüşse yeni snapshot alınır. İmzalı cursor aynı sürüm, sorgu, sahip ve süreye bağlanır. Bütçede bölünen blokta offset, truncated ve next zorunlu. Tokenizer yoksa byte sınırı açıkça bildirilir.
5. [P0/P4/P5/P6](../../poc/api/README.md) sentetik denemeler. **MEASURED** 9 alan, 179 B tam JSON, 18 B fark, sayfalı 294 B. **NOT RUN** gerçek değişken DOM, çoklu charset, Rust, güvenlik izolasyonu ve token. Gelecek ölçümde aynı model/tokenizer sürümü, şemalar, tüm istekler, hata ve devam yanıtları birlikte sayılmalı.

Güncelleme · [P6b](../../poc/api/tokens.json) ile sabit kodlama ve sentetik araç zarfları ölçüldü. İlk P6'dan ayrı tutuldu. Gerçek istemci uçtan uca token kullanımı açık.
