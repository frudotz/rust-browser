# Ürün sözleşmesi · öneri
13 Aralık 2026 · INFERRED · [ana metin](../../MASTER_BRIEF.md) ve kullanıcı ekleri. Çevrimdışı yerel kontrol, ücretsiz model bağımsız kullanım ve açık kaynak dağıtım amaçtır. Anafor ilk entegrasyon adayıdır. Bulut hesabı, sohbet ve gerçek kullanıcı verisi gerekmemeli.

|Kim|İş ve çıktı|Kabul / olumsuz koşul|
|---|---|---|
|Araştırmacı|İzinli dokümandan kaynaklı tablo ve alıntı, tekrar okumada fark|Fiyat, tarih, dipnot, link, uyarı ve kod fixture alanlarının tamamı korunur. Eksikse partial, otomatik başarı yok|
|QA ajanı|Yeni oturum, hedefe git, AX ile bul, insan onaylı etkileşim|Aynı isimli iki düğümde seçim istenir. Yeniden yönlendirme sonrası eski ref reddedilir. Çökmede eylem tekrarlanmaz|
|Operatör|UI kapalıyken CLI/MCP işi durdurur ve devralır|Yetki iptalinden sonra yeni istek yok. Kuyruk temizlenir. Başlamış dış etki unknown olarak raporlanır|
|Günlük kullanıcı|Faz 2 adres, sekme, gezinme, geçmiş, favori, izin, TLS, indirme, profil, kurtarma, kısayol, kaynak göstergesi|İki profil arası veri geçişi sıfır. Hatalı TLS bloklanır. Klavye ve ekran okuyucuyla tam yol, çökmeden dönüşte POST yeniden gönderilmez|
|Sistem uzmanı|Ağ ve süreç yükünü teşhis eder|Başlıklar ve parametreler maskeli. Tahmin, paylaşılan ve ölçülen ayrı. Aktif çağrı ve form uyutulmaz|

Sonraki adaylar çalışma alanı, dikey/sabit sekme, bölünmüş görünüm, reader, filtre, oyun modu ve DevTools. Parola, profil içe aktarma ve sync ayrı güvenlik kapısı gerektirir. [Uyumluluk](06-engine-capability-matrix.md) kanıtı olmadan özellik ilan edilmez.
 
Başarı birimi doğru ve izinli tamamlanmış görevdir. Uzun dönem hedefi fallback dahil ≥%99. Bir yetki ihlali ya da sessiz kritik kayıp sürümü durdurur. Günlük bellek ana hedefi ek talimatla %50, ileri hedef %70. İlk %25 yalnız ara deney eşiği. Ajan hedefleri [şartnamede](resource-efficiency.md). İşlev eşitliği için aynı başarılı girdi, aynı oturum sınıfı, aynı kalıcılık, erişilebilirlik, arka plan ve medya davranışı gerekir.
