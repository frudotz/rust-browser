# ADR-0007 · Eklenti Çalışma Zamanı Güvenlik Politikası (CEF Chrome Style Önceliği)

- **Durum:** Kabul Edildi
- **Tarih:** 2026-12-13
- **Dayanaklar:** [extension-compatibility-security.md](../research/extension-compatibility-security.md), [chrome-parity-requirements.md](../research/chrome-parity-requirements.md)

## Bağlam
Codex'in 19 vektörlü kaynak denetimi, Orbit (`5e0e2dd`) ve Stanene (`a57ba17`) depolarındaki CEF Alloy + JS shim eklenti köprüsünün şu kritik ihlalleri ürettiğini doğruladı:
- `activeTab + scripting` iznini sessizce kalıcı `<all_urls>` erişimine dönüştürme;
- İsteğe bağlı `nativeMessaging` iznini zorunlu listeye taşıma ve içe aktarmada izin istemini atlama;
- Global `--load-extension` ile profiller arası sızma ve doğrulanmamış gizli/ajan pencere davranışı;
- CRX3 paketlerinde Chrome Web Store yayıncı kanıtı (publisher proof) eksikliği;
- Güncelleme sırasında `https://*/* → <all_urls>` genişlemesini atlama.

## Karar
1. **Değişmez Güvenlik Kuralı:** `aday yetkileri ⊆ aynı kullanıcı onayıyla Chrome yetkileri`. Aynı onayla Chrome'dan geniş yetki veren tek bir işlem bile sürümü engeller.
2. **Alloy Shim Eklentileri Kapalı:** Üçüncü taraf MV3 eklentileri, izin eşdeğerliği deneysel olarak kanıtlanana kadar kapalı tutulur; Orbit/Stanene'nin manifest yeniden yazma dönüşümleri kesinlikle alınmaz.
3. **Öncelikli Eklenti Yolu — CEF Chrome Style:** Stage D'de önce CEF 158 Chrome Style (`cef_browser_view_create` + `NORMAL` toolbar) ile özgün manifest, yerel izin diyalogu, gerçek `activeTab`, profil izolasyonu ve DevTools eklenti panelleri prototiplenir.
4. **Dar Yama Son Çaredir:** Chrome Style pencere kısıtı ürünü engellemedikçe özel Chromium/CEF C++ yaması açılmaz; açılsa dahi güvenlik güncellemesi yama yüzünden bekletilmez.
5. **Kabul Testi:** 7 temsili eklenti (Bitwarden, uBlock Origin Lite, Dark Reader, Tampermonkey, SponsorBlock, SingleFile, React Developer Tools) sentetik hesaplar ve izole profillerde referans Chrome ile birebir karşılaştırılmadan eklenti desteği GA ilan edilmez.
