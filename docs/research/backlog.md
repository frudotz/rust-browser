# Geliştirme ve doğrulama backlog'u
Öneri · her satır bağımsız kabul birimi, durum BACKLOG. Faz 0 devamı dışındaki işler açık onaya bağlı. [Performans iş paketleri](performance-backlog.md) ayrı seçilir.

|ID · öncelik|Amaç / kapsam dışı|Bağımlılık · risk|Kabul ve test|Saat|
|---|---|---|---|---:|
|F01 P0|CEF P1 / fork yok|arşiv kökeni · sandbox|iki platformda signed helper, input, iki sekme, render, navigasyon ve izolasyon izi|32–72|
|F02 P0|UI P2 / tema pazarı yok|F01 · IME|child ve OSR ile Retina, DPI, focus, AX, video, resize matrisi|24–60|
|F03 P1|P3 hafif motor / kişisel veri yok|izole test cihazı · sandbox|offline JS/DOM/render fixture ve unsupported listesi, güvenlik engelinde ret|12–28|
|F04 P0|Referans matrisi / bulut yok|cihaz · ölçüm yanlılığı|09 protokolü, OS sayaç kalibrasyonu, varyans ve hata kaydı|32–80|
|A01 P0|Broker ve IPC / uzaktan erişim yok|onay · kimlik|iki istemciyle yanlış sahip, stale ve replay reddi|64–120|
|A02 P0|Statik yol / JS yok|A01 · eksik veri|charset, limit, redirect, tablo ve kaynak golden testleri|48–90|
|A03 P0|Chromium adaptör / kişisel profil yok|A01 ve güvenlik · egress|pipe, izole kök, tüm ağ yolları policy testi, çökme sonrası temizlik|80–160|
|A04 P0|MCP CLI SDK / keyfi JS yok|A02 A03 · eski ref|Codex ile izinli okuma, iki oturum, cancel ve deny kayıtları|48–100|
|A05 P0|Kaynak ölçümü / otomatik discard yok|A03 · kuyruk|P7 gerçek child, yükte adalet ve limit, hata iş başına rapor|40–70|
|D01 P1|Native gezinme / sync yok|F02 A03 · input|klavye, ekran okuyucu, TLS, adres, geçmiş, favori, dosya ve crash regresyonu|280–580|
|D02 P1|Ajan paneli / otomatik devralma yok|D01 A04 · gizlilik|beş ekran, iptal ve tek sahipli devir, maskeli inspector|200–420|
|X01 P2|Deneysel routing / varsayılan açık değil|F03 F04 · çifte yük|başarı ve maliyet kapısı, aksi halde çıkar|180–480|
|S01 P0|Her aşamada tedarik ve yayın / otomatik mağaza yok|F01 ve seçilen grafik · lisans|imza, transitif SBOM, iki yükseltme ve güvenli rollback, dış inceleme|360–800|
