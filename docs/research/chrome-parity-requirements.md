# Faz 0.3 · Chrome Parity Gereklilikleri ve Chrome Replacement Index (CRI)

13 Aralık 2026 · Nihai hedef: **CRI > 90 / 100** (gerçek kullanıcı iş akışlarına dayalı) + **Bağımsız Zorunlu Güvenlik Kapısı (PASS)**.
Güvenlik CRI puanına **dahil edilmez**; herhangi bir zorunlu güvenlik kapısı başarısızsa CRI skoru kaç olursa olsun sürüm **NO-GO** kalır.

---

## 1. Chrome Replacement Index (CRI) Puanlama Modeli

### Ağırlıklar ve Zorunlu Alt Eşikler (Kritik Eksik Telafi Edilemez)
Çok sayıda küçük özelliğin tamamlanmasıyla kritik bir alanın gizlenmesini önlemek için **her alan en az %80 alt eşiği** ve **her kritik gereklilik (P0) en az 3/4 güvenilirlik puanı** almak zorundadır.

| # | Alan | Ağırlık | Zorunlu Alt Eşik | Puanlama Ölçütü (0–4 İş Akışı Ölçeği) |
|---|---|---:|---:|---|
| 1 | **Web Standartları ve Site Uyumluluğu** | **25** | ≥ 22,5 (%90) | WPT alt kümesi, ilk 50 gerçek web uygulaması (Gmail, GitHub, Figma, Docs, Meet, YouTube, bankacılık/SSO), WebGL/WebGPU/WebRTC/SW/HTTP3 |
| 2 | **Temel Tarayıcı Özellikleri** | **20** | ≥ 18,0 (%90) | Sekmeler, gruplar/Space'ler, çoklu pencere, omnibox, yer imleri, geçmiş, indirmeler, oturum kurtarma, profiller, gizli mod, bul, yakınlaştır, yazdır/PDF, sürükle-bırak, kısayollar, varsayılan tarayıcı |
| 3 | **Eklenti Ekosistemi** | **15** | ≥ 12,0 (%80) | Chrome Web Store kurulumu, imzalı CRX doğrulaması, MV3, SW/content scripts/DNR/storage/tabs/scripting/identity/contextMenus/commands/sidePanel/DevTools/nativeMessaging, ilk 7 temsili eklenti |
| 4 | **Medya ve İletişim** | **10** | ≥ 8,0 (%80) | H.264/AAC/VP9/AV1/HEVC, donanım hızlandırma, MSE, WebRTC kamera/mikrofon/ekran paylaşımı, PiP, yasal DRM alternatifi |
| 5 | **Kimlik Doğrulama ve Kimlik Bilgileri** | **10** | ≥ 8,5 (%85) | Parola yöneticisi + otomatik doldurma, OS Keychain izolasyonu, WebAuthn/Passkeys, OAuth yönlendirmeleri, SSO, güvenli profil aktarımı |
| 6 | **Kullanıcı Deneyimi ve Erişilebilirlik** | **10** | ≥ 8,5 (%85) | Klavye gezinmesi, ekran okuyucu (VoiceOver/NVDA) + `AXWebArea`, IME (Türkçe/CJK), TR/EN yerelleştirme, HiDPI/çoklu monitör, yerel menüler, yatay/dikey sekmeler, açık/koyu tema |
| 7 | **Platform Bütünleşmesi ve Güncellemeler** | **10** | ≥ 8,5 (%85) | Site izinleri + iptali, izleme koruması, güvenli DNS (DoH), imzalı güncellemeler (Sparkle/Win), çökme kurtarma, rollback güvenliği, acil Chromium güvenlik yaması SLA'sı |
| **TOPLAM** | **CRI** | **100** | **> 90,0** | **+ Bağımsız Zorunlu Güvenlik Kapısı: %100 PASS (CRI dışı)** |

*İş akışı puan ölçeği:* `0` = Yok/Çalışmıyor · `1` = Yalnızca PoC · `2` = Temel işlev var ama kritik hata/eksik var · `3` = Günlük kullanımda güvenilir, küçük uç durumlar açık · `4` = Chrome düzeyinde güvenilirlik, erişilebilirlik ve hata kurtarma doğrulandı.

---

## 2. Alan Bazlı Kabul Kriterleri ve Mevcut Faz 0.3 Durumu

### 2.1 Web Standartları ve Site Uyumluluğu (25 puan)
- **Kapsam:** HTML5, CSS, JS/ES, WebAssembly, WebGL, WebGPU, WebRTC, medya yakalama, ekran paylaşımı, bildirimler, Service Workers, çerezler, `localStorage`, IndexedDB, WebSocket, HTTP/3, QUIC, IPv6, konum, pano ve File System Access API.
- **Kabul kriteri:** Uyumluluk Modunda varsayılan motor **Chromium (CEF 158+)** olduğundan motor tabanlı uyumluluk yüksektir; ancak CEF Alloy'da ekran paylaşımı, bildirim, dosya seçici, izin şeridi ve WebRTC diyaloglarının gömülü arayüzle bağlanması şarttır. Adaptif Modda Blitz yalnızca salt okunur, oturumsuz statik belgelerde devreye girer; form, ödeme, JS uygulaması, oturumlu sayfa ve belirsiz sayfa daima Chromium'da açılır.

### 2.2 Temel Tarayıcı Özellikleri (20 puan)
- **Kapsam:** Yatay/dikey sekmeler, sekme grupları, isteğe bağlı Space'ler, çoklu pencere, omnibox + arama önerileri, yer imleri, geçmiş, indirmeler, çökme sonrası oturum kurtarma, izole profiller, gizli pencere (diske sıfır kalıntı), sayfa içi bul (`Cmd/Ctrl+F`), yakınlaştırma, yazdırma/PDF, dosya açma/sürükle-bırak, Chrome uyumlu kısayollar, varsayılan tarayıcı kaydı.
- **Kabul kriteri:** 49 adımlı otomatik smoke test (Orbit `scripts/smoke_test.py` deseni) + sekme kapat/geri aç (`Cmd+Shift+T`), sabitleme, çoklu profil çerez izolasyonu, PDF görüntüleme ve yazdırma diyaloğu sıfır hatayla geçmeli.

### 2.3 Eklenti Ekosistemi (15 puan)
- **Kapsam:** Chrome Web Store kurulumu, CRX3 geliştirici + yayıncı imza doğrulaması, MV3, arka plan SW, content scripts, action/popup, tabs/windows, scripting, storage, `declarativeNetRequest`, identity, contextMenus, commands, permissions, `nativeMessaging`, DevTools ve side panel.
- **Zorunlu güvenlik koşulu:** Kullanıcı onayından **daha geniş izin asla sessizce verilmez** (Orbit'in Alloy shim'indeki `activeTab+scripting → <all_urls>` genişlemesi kabul edilmez; bkz. [Eklenti Güvenliği](extension-compatibility-security.md)).
- **Temsili eklenti doğrulama paketi (sentetik hesap + izole profil):** Bitwarden, uBlock Origin Lite, Dark Reader, Tampermonkey, SponsorBlock, SingleFile, React Developer Tools.

### 2.4 Medya ve İletişim (10 puan)
- **Kapsam:** VP9, AV1, Opus (açık/telifsiz — stok CEF'te hazır); H.264, AAC, HEVC (donanım/patent koşullu); MSE, EME/DRM, donanım hızlandırma, PiP, ekran paylaşımı, WebRTC görüşme.
- **Yasal sınır:** Stok CEF H.264/AAC içermez; FFmpeg yazılım H.264/AAC derlemesi patent havuzu riski taşır ([Orbit `docs/codecs.md`](https://github.com/emilnator/orbit/blob/5e0e2dd/docs/codecs.md)). Widevine Google lisansı gerektirir.

### 2.5 Kimlik Doğrulama ve Kimlik Bilgileri (10 puan)
- **Kapsam:** Parola yöneticisi + otomatik doldurma, uygulamaya özel OS Keychain öğesi (paylaşımlı `"Chromium Safe Storage"` yasak!), WebAuthn/Passkeys, OAuth yönlendirmeleri, kurumsal SSO, güvenli profil içe aktarımı (Chrome/Arc/Safari/Firefox).
- **Kabul kriteri:** Parola metni Chromium/Keychain dışına düz metin çıkmaz; Passkey için macOS Apple entitlement (`provisioning.rs`) gerekliliği açıkça belgelenir, haricî FIDO2 güvenlik anahtarı ve Bitwarden/1Password eklenti yolu desteklenir.

### 2.6 Kullanıcı Deneyimi ve Erişilebilirlik (10 puan)
- **Kapsam:** Tam klavye gezinmesi, macOS VoiceOver (`AXWebArea` otomatik etkinleştirme — Orbit PR `#6` deseni) ve Windows UIA/NVDA, IME (Türkçe ölü tuşlar + CJK bileşimi iptalde seçili metin kaybı olmadan), TR/EN yerelleştirme, HiDPI/çoklu monitör, yerel menüler ve diyaloglar, açık/koyu tema, yatay/dikey sekme seçeneği, motor göstergesi, kaynak monitörü, izin panosu ve About/Licenses ekranı.

### 2.7 Platform Bütünleşmesi ve Güncellemeler (10 puan)
- **Kapsam:** Site izin yönetimi + tek tıkla iptal, yerleşik izleme/reklam engelleme (`adblock-rust` / DNR), DoH (Secure DNS), EdDSA imzalı güncellemeler (Sparkle macOS), çökme kurtarma, profil yedekli rollback ve acil Chromium güvenlik güncellemesi süreci ([Upstream Bakım](upstream-maintenance-strategy.md)).

---

## 3. Chrome'a Özel / Lisans Kısıtlı Hizmetler için Yasal ve Güvenli Alternatifler

Dış lisans veya Google yetkisi gerektiren hiçbir yetenek varmış gibi vaat edilmez:

| Chrome Özelliği | Kısıt / Neden Doğrudan Eşlenemez? | Yasal ve Güvenli Alternatifimiz |
|---|---|---|
| **Chrome Sync** | Google tescilli sunucu API'si ve OAuth istemci kısıtı | Yerel şifreli/sınırlı dışa-içe aktarma (`sync.rs` deseni), isteğe bağlı uçtan uca şifreli açık kaynak eşitleme (Faz 3) veya parola için Bitwarden/1Password/iCloud Keychain |
| **Widevine EME / DRM** | Google CDM sözleşmesi ve imzalı ikili lisansı gerektirir | macOS'ta Netflix/Spotify/Disney+ ve SSO akışları için **yerleşik `WKWebView` + Apple FairPlay** yönlendirmesi (Orbit `engines.rs` deseni, ayrı çerez ve açık kullanıcı göstergesiyle); Windows/Linux'ta açık lisans uyarısı |
| **Tescilli H.264 / AAC Codec** | Yazılım FFmpeg H.264/AAC dağıtımı patent havuzu riski taşır | Varsayılan kamu dağıtımında stok CEF (VP9/AV1/Opus) + işletim sistemi donanım çözücüsü (macOS VideoToolbox / HEVC) araştırılır; patent incelemesi tamamlanmadan tescilli FFmpeg kamu ikilisi dağıtılmaz |
| **Google Safe Browsing API** | Google API anahtarı ve kota/gizlilik koşulları gerektirir | Açık kullanıcı bildirimi (Stanene `ADR-0005` deseni) + yerleşik `adblock-rust` kimlik avı/zararlı alan listeleri + isteğe bağlı filtreleyici DoH (Quad9 / Cloudflare Security); ileride izinli API değerlendirilir |
| **Apple Platform Passkeys** | Apple'dan özel Developer ID provisioning entitlement gerektirir | Entitlement alınana kadar haricî FIDO2/CTAP2 güvenlik anahtarları + parola yöneticisi passkey eklentileri (Bitwarden/1Password) desteklenir |

---

## 4. Başlangıç CRI Tahmini (Mevcut Durum vs. Aşama Hedefleri)

| Aşama | Web (25) | Core (20) | Eklenti (15) | Medya (10) | Auth (10) | UX/A11y (10) | Platform (10) | **Tahmini CRI** | Güvenlik Kapısı |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Mevcut Faz 0.2 PoC** | 12 | 4 | 0 | 3 | 1 | 2 | 2 | **24 / 100** | AÇIK (B1–B4, Win BLOCKED) |
| **Orbit `v0.1.10` Referans (macOS)** | 22 | 17 | 9 *(Alloy riskli)* | 6 | 6 | 7 | 7 | **74 / 100** | **FAIL** (`activeTab` genişlemesi, CRX publisher yok) |
| **Hedef Faz 2 (macOS Alpha)** | 23 | 18 | 12 | 7,5 | 8 | 8,5 | 8,5 | **85,5 / 100** | PASS (macOS; Win/DRM açık) |
| **Hedef Faz 3 (GA — Nihai)** | **24** | **19** | **13,5** | **8,5** | **9** | **9** | **9** | **92,0 / 100** | **%100 PASS (Zorunlu)** |
