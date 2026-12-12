# Sınırlı HTTP ve araç deneyleri

13 Aralık 2026, macOS arm64, Python 3.9.6 standart kitaplığı, Codex CLI 0.177.3. [Makine](../../benchmarks/environment.txt) · [ham kayıt](raw.json) · [girdi](doc.html). Kökten `python3 poc/api/run.py` çalıştırılır. Tek süreçten sıralı beşer tekrar, ilk dahil, Python optimizasyonu kapalı olmalı. Yeni çalışma raw.json üzerine yazar. Codex PATH üzerinde olmalı. Her keşif için geçici HOME ve CODEX_HOME ile boş ayar alanı açılır. Kimlik bilgisi, kullanıcı yapılandırması, model turu veya ödeme gerekmez. Araştırma kabuğunda dış ağ ve yerel TCP dinleme kapalıydı.

|Hipotez ve test|MEASURED, 5/5|Sınır|
|---|---|---|
|P0 HTTP 1.1 yanıtından işaretli alanlar korunur, limitler işler|9 alan ve Markdown değerleri, 1025 baytı reddetme ve 20 ms okuma zaman aşımı doğrulandı|AF_UNIX socketpair, sentetik Host, UTF-8, elle tanımlı etiket ve tablo şekli. DNS, TLS, sıkıştırma, gerçek site ve genel HTML dönüşümü NOT RUN|
|P4 stdio keşfi ve durum ayrımı mümkün|Gerçek Codex app-server mcpServerStatus/list dört araç buldu. Python denetleyici ayrıca iki sid üzerinde farklı durumları, geçersiz sid ve hedef reddini, bekleyen isteğin iptalini, sonrasında okuma ve sid içermeyen audit satırlarını sınadı|İki ayrı süreç deneyi. Codex araç çağırmadı. Sahte düğme sayacı ve bekleme kaydı, tek istemciye ait sid'ler. Sızan geçerli sid ile saldırgan ayrımı, çalışan I/O iptali ve OS izolasyonu kanıtlanmadı|
|P5 gerekli alan denetimi yanlış başarıyı engeller|Eksik ücret için izinli tek yeni okuma, izinsiz eksik sayfada durma, statik ve JS yönlendirmesi, belirsiz click için tekrar yok|Başarı anahtarı bilinen sentetik veri. Mock motor doğru fixture'ı döndürür. JS veya gerçek yan etki çalıştırılmaz|
|P6 tek alan değişiminde delta küçülür|Eski ve yeni JSON 179'ar B, fark 18 B, üç sayfa birlikte 294 B. Geri kurma eşitliği sınandı|Sabit ve eşsiz HTML id, üç satırlık sayfalar. json_bytes dizisinin sırası eski, yeni, delta, sayfalar. İlk tam yanıt + fark 197 B, iki tam yanıt 358 B. Zarf, şema, istek ve tekrar maliyeti hariç. Tokenizer bulunmadı, token NOT RUN|

Süreler deney başına uçtan uca perf_counter_ns farkı, milisaniye. p50 üçüncü, p95 beşinci sıralı değer, variance_ms2 örneklem varyansı. P0 beklemeyi, P4 süreç oluşturmayı ve keşfi içerir. P5 karar dallarının birim sınamasıdır. Sürelerin ürün veya motor hızı olarak kullanılması geçersizdir. Tekrarlar arası sistem yükü kontrol edilmedi. Başarısızlıkta ok=false ve sıfırdan farklı çıkış. Ham audit yalnız sentetik olay içerir. mcp.py genel amaçlı sunucu olarak kullanılmamalı.

İnceleme öncesi [ilk kayıt](before-review.json) korundu. Yeni P4 istemci kimliği yerine iç olay sayacı, bilinmeyen eylem için sabit ad kullanıyor. Sentetik private-marker günlükte bulunmamalı. Beş tekrar geçti. Bu değişiklik çok istemcili yetkilendirme kanıtı sağlamaz.

## P6b · Sonradan eklenen tokenizer deneyi
13.12.2026 · MEASURED. İlk P6'daki NOT RUN tokenizer kaydı o koşu için geçerli. [Yeni kod](count_tokens.py) ve [sonuç](tokens.json). Örnek kodlama GPT-4o için o200k_base, tiktoken 0.9.0, Python 3.9.6. Hiçbir model çağrılmadı. Beş aynı fixture çıktısı, dört keşif aracı ve bir sentetik extract şeması bir defa, compact JSON-RPC istek ve yanıtları ayrı ayrı sayıldı. İlk tam belge + güncellenmiş tam belge, ilk + fark, ilk + üç sayfa karşılaştırıldı. Sunucu bu extract aracını çalıştırmıyor. Sayım serileştirilmiş test akışına aittir. Model mesaj biçimi, sistem talimatları ve her turda yeniden aktarılan geçmiş kapsam dışı. P6b tekrarlanabilirlik deneyi, örneklem çeşitliliği yok.

```sh
D=$(mktemp -d)
python3 -m pip install --only-binary=:all: --target "$D" tiktoken==0.9.0
curl -fsSL https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken -o "$D/o200k_base.tiktoken"
PYTHONPATH="$D" python3 poc/api/count_tokens.py "$D/o200k_base.tiktoken"
```
Sözlük SHA-256 kodda kontrol edilir. Bağımlılıklar regex 2026.1.15, requests 2.32.5, certifi 2026.11.20, charset-normalizer 3.5.3, urllib3 2.6.3, idna 3.20. Geçici paket alanı 11 MiB.
