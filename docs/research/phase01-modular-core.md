# Phase 0.1 — Agent Daemon, Resource Governor ve Desktop Browser İçin Ortak Modüler Rust Çekirdek Mimarisi

13 Aralık 2026 · Phase 0.1 (WP6) · **PROPOSED ARCHITECTURE** (Codex inceleme geribildirimleriyle güncellendi). [Bağımsız inceleme](phase01-independent-review.md) · [Motor ve GPUI+CEF bulguları](phase01-engines-and-gpui-cef.md) · [Renderer ve yaşam döngüsü bulguları](phase01-renderer-and-lifecycle.md) · [Tehdit modeli](08-threat-model.md).

## 1. Stratejik Amaç: Tek Çekirdek, Üç Ürün Yüzeyi

Phase 0 mimari itirazı (`c59cc59`) ve Phase 0.1 deneyleri ortak bir mimari ihtiyacı netleştirdi:
- **Phase 1'de** öncelikli teslimat **Rust Agent Daemon + Resource Governor** olacaktır.
- **Phase 2+'da** hedeflenen **bağımsız, düşük kaynak tüketimli masaüstü tarayıcı (GPUI + CEF Alloy + İsteğe Bağlı Statik Okuyucu)**, Agent Daemon'ın üzerine eklenen ayrı bir kod tabanı değil; **aynı Rust çekirdek crate'lerinin (`rb-*` workspace)** ikinci bir istemci kabuğu olmalıdır.

---

## 2. Modüler Rust Workspace ve Bağımlılık Yönü

Bağımlılık tersine çevirme (Dependency Inversion) kuralı kesindir: somut motor adaptörleri (`rb-engine-cdp`, `rb-engine-cef`) **`rb-engine-api` ve `rb-core`'a bağımlıdır**; çekirdek crate'ler hiçbir motoru veya UI kütüphanesini tanımaz. Somut motor seçimi yalnızca en üstteki uygulama birleştirme kökünde (`rb-agent-daemon`, `rb-desktop-gpui`) yapılır.

```mermaid
graph TD
    subgraph Surfaces ["Uygulama Birleştirme Kökleri (Somut Motor Seçimi)"]
        MCP["rb-agent-daemon<br/>(MCP / CLI / SDK)"]
        GOV_HOST["rb-governor-host<br/>(Chrome MV3 Native Messaging)"]
        DESKTOP["rb-desktop-gpui<br/>(GPUI Masaüstü Kabuğu + Okuyucu)"]
    end

    subgraph Adapters ["Motor ve Ayrıştırıcı Adaptörleri (İzole Süreçler)"]
        CDP["rb-engine-cdp<br/>(On-Demand Chromium, Pipe IPC)"]
        CEF["rb-engine-cef<br/>(Sandboxed CEF Alloy, Sıcak Havuz)"]
        PARSE_PROC["rb-parser-worker<br/>(Ayrı Kısıtlı Ayrıştırıcı Süreci)"]
    end

    subgraph Core ["Ortak Rust Çekirdeği (Sıfır UI / Sıfır Somut Motor Bağımlılığı)"]
        POLICY["rb-policy<br/>(Egress/SSRF, Korumalar, Audit)"]
        SESSION["rb-session<br/>(Partition İzolasyonu, Şifreli K2 Deposu)"]
        LIFECYCLE["rb-governor<br/>(Bellek Bütçesi, OS Pressure, Tahminli Skor)"]
        ENGINE_API["rb-engine-api<br/>(BrowserEngine, LifecycleControl Trait'leri)"]
        CORE["rb-core<br/>(Tipler, Bütçe, Hata ve Sözleşme Şemaları)"]
    end

    MCP --> POLICY & SESSION & LIFECYCLE & ENGINE_API & CDP & PARSE_PROC
    GOV_HOST --> POLICY & LIFECYCLE
    DESKTOP --> POLICY & SESSION & LIFECYCLE & ENGINE_API & CEF & PARSE_PROC

    CDP & CEF --> ENGINE_API & CORE
    PARSE_PROC --> POLICY & CORE
    POLICY & SESSION & LIFECYCLE & ENGINE_API --> CORE
```

### Crate Sorumluluk, Güvenlik ve Sözleşme Sınırları

|Crate|Sorumluluk|Kritik Güvenlik ve Sözleşme Kuralı|
|---|---|---|
|`rb-core`|Temel tipler (`TabId`, `SessionId`, `Origin`, `DocumentVersion`, `MemoryBudget`), olay şeması|Sıfır I/O, sıfır `unsafe`, deterministik birim testli|
|`rb-policy`|Alan adı/egress izin listesi, yönlendirme ve alt-kaynak dahil ortak ağ/SSRF denetimi, korumalı sekme yüklemleri (ses, medya, WebRTC, kirli form, aktif görev), imzalı audit|Fail-closed; belirsizlikte hem dış ağ isteği hem sekme tahliyesi reddedilir|
|`rb-session`|Her güven alanı (kişisel vs ajan) için ayrı profil/partition dizini; isteğe bağlı, varsayılan kapalı şifreli K2 snapshot deposu|Oturum+sekme+köken+belge sürümüne bağlı; parola/gizli/OTP/belirteç dışlama + yönlendirmede enjeksiyon reddi + TTL silme|
|`rb-governor`|Global bellek bütçesi (`G`), oturum kotası (`B_i`), OS bellek baskısı (`dispatch_source` / Job Object / cgroup v2), 30 sn histerezis, tahminli yerel skorlayıcı|Korumalı sekme sayısı sıcak havuz sınırını (>5) aşarsa yeni işi bekletir (`Busy`), korumalı sekmeyi zorla tahliye etmez; tahliye öncesi korumayı yeniden doğrular|
|`rb-parser-worker`|[Tehdit modeli](08-threat-model.md) gereği ayrı kısıtlı süreçte çalışan `html5ever` ayrıştırıcı, semantik diff ve okuyucu DOM üreteci|Kimlik doğrulamalı IPC; JS çalıştırmaz; güvenilmeyen HTML ana tarayıcı/broker sürecinde ayrıştırılmaz|
|`rb-engine-api`|Motor bağımsız async trait'ler ve yetenek keşfi (`Capabilities`: freeze, discard, same_site, snapshot)|Desteklenmeyen yetenek sessizce geçilmez (`UnsupportedCapability`); `forciblyPurgeJavaScriptMemory` gibi yıkıcı çağrılar sözleşme gereği yasaktır|
|`rb-engine-cdp`|İhtiyaçta başlatılan (`on-demand`) geçici profilli yönetilen Chromium adaptörü (CDP pipe — açık TCP portu yok)|İş bitiminde ve boşta kapanarak sürekli ikinci profil maliyetini (`+247 MiB`) sıfırlar|
|`rb-engine-cef`|Sandboxed CEF Alloy adaptörü (`no_sandbox=0` fail-closed, imzalı Helper paketleri, sıcak havuz + `on_before_close` doğrulamalı tam kapatma)|Phase 0.2'de tek süreç GPUI+CEF ve gerçek GPU/renderer bellek iadesi kanıtlanmadan üretim kapsamına alınmaz|
|`rb-agent-daemon`|MCP sunucusu, CLI ve SDK ön yüzü (`rb-parser-worker` + `rb-engine-cdp` orkestrasyonu)|Phase 1 ana ürünü; kullanıcının kişisel tarayıcı profiline asla erişmez|
|`rb-desktop-gpui`|GPUI 0.3+ yerel kabuk + isteğe bağlı Okuyucu Modu + `rb-engine-cef` konağı|Phase 2 ürünü; Phase 1 çekirdek crate'lerini değiştirmeden tüketir|

---

## 3. Aşamalı Yol Haritası ve Phase 0.2 Zorunlu Çıkış Kapıları

Bağımsız mühendislik incelemesi ([phase01-independent-review.md](phase01-independent-review.md)) uyarınca **Phase 1 üretim geliştirmesine geçmeden önce** aşağıdaki Phase 0.2 çıkış kapıları kapatılmalıdır:

1. **Tek Süreç GPUI + CEF Bütünleşmesi ve Gerçek Bellek İadesi:** GPUI ve CEF'i aynı ana süreçte çalıştır (olay döngüsü, FFI nesne ömrü, kapanış sırası); 1/3/5 canlı görünüm sıcak havuzunda tekrarlı açma-kapama ve `on_before_close` onayıyla GPU + renderer belleğinin gerçekten geri döndüğünü kanıtla.
2. **Güvenlik ve İzolasyon Doğrulaması (BLOCKER):**
   - `K2` snapshot: varsayılan kapalı, şifreli, oturum+sekme+köken+sürüm bağlı, sahte parola/OTP/token/redirect negatif sızıntı testleriyle doğrulanmış.
   - `E3` (`--process-per-site`): farklı-site iframe, aynı sitede farklı kökenler, COOP/OAC ve çökme etki alanı testleri.
   - İmzalı macOS arm64 ve Windows x64 CEF paketlerinde süreç rolü bazında OS sandbox, TLS reddi ve Safe Browsing çalışma zamanı doğrulaması.
   - Ayrı `rb-parser-worker` süreci, kimlik doğrulamalı IPC, yönlendirme/alt-kaynak egress denetimi, >5 korumalı sekmede geri-basınç (backpressure), iptal/çökme/temizlik testleri.
3. **Eşdeğer Günlük Performans ve UX Kabulü:**
   - Odak-içi kullanıcı tıklamasından etkileşime ek p95 ≤ 500 ms hedefinin yerel, önbellekli ve ağ koşullarında ayrı ölçümü.
   - Gerçek reklam filtresi A/B testi (sabit liste hash'i ile uBOL vs Brave Shields) ve `html5ever` + görsel/tablo destekli gerçek okuyucu kıyaslaması.
   - [Kaynak şartnamesi](resource-efficiency.md) uyarınca dengeli sırada eşlenmiş günlük izler, tüm süreç maliyetleri (Node/host/eklenti dahil), E ve K sınıfları ayrı raporlu, %95 güven aralığı alt sınırı kontrolü.

Bu kapılar geçildikten sonra **Phase 1 (Agent Daemon + Resource Governor)** ve ardından aynı çekirdek üzerine **Phase 2 (Desktop Browser Alpha)** başlatılacaktır.
