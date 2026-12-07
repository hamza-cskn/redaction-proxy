# Veritabanı desteği: sandbox'taki uygulama için login

Son güncelleme: 2026-12-07. Yön kararlaştırıldı, kod yok.
Senaryo numaraları `docs/use-cases.md` içindeki numaralar.

## 1. Kararlar

Kullanıcı kararları, 2026-12-07:

- **Agent'ın veritabanına sorgu atması bizim işimiz değil.** Kullanıcıya önerilen yol kendi MCP server'ı. MCP server yazmıyoruz, yönetmiyoruz.
- **Biz yalnızca sandbox'ta çalışan uygulamayı destekliyoruz:** uygulamanın kendi bağlantısı, migration'lar, entegrasyon testleri (54-56, 111).
- **Proxy şimdilik yalnızca login'i yapar.** Parola sandbox'a girmez. Login'den sonrası olduğu gibi geçer, sonuçlar gizlenmez.
- **Sonuçları gizlemek ertelendi** (bölüm 5).
- **Fazla soyutlama yok.** Gerçekten ortak olan kod paylaşılabilir (marker çözme, host bağlaması, onay, TLS). Protokole özel kısım o veritabanına göre yazılır ve optimize edilir; hepsini tek kalıba sokan bir katman kurulmaz.

## 2. Şu an

Uygulama `DATABASE_URL=postgres://app:__redacted_password_x__@db.internal:5432/app` ile bağlanınca:

1. Parola marker. Host iç ad ise stand-in; gateway onu gerçek ada çevirir.
2. Gateway bağlantıyı tanımaz, ham TCP sayar (`gateway.sniff`, `KindRaw`). Strict'te ham TCP yalnızca `uninspected` host'a gider; değilse bağlantı nedeni söylenmeden kapanır (`gateway.handle`).
3. Host `uninspected` ise byte'lar iki yönde kopyalanır (`gateway.tunnel`). Sunucu SCRAM ister, istemci kanıtı marker'dan hesaplar, login başarısız.

Eksik olan tek şey login. Veri bu yolda bugün de gizlenmiyor.

## 3. Tasarım (önce Postgres)

Aşağıdakiler öneri; protokol ayrıntıları hafızadan yazıldı, kod yazılırken PostgreSQL dokümanından doğrulanacak.

- **Policy aynı kalır.** Host `allow`'da portuyla ve `uninspected`'te olmalı, bugünkü gibi. Login'den sonrası denetlenmediği için bu izni kullanıcının bilerek vermesi doğru. `uninspected`, host'un bütün portlarını kapsar.
- **Tanıma:** gateway `uninspected` host'a giden bağlantının ilk byte'larında Postgres görürse login koduna verir. Başka ham trafik eskisi gibi geçer.
- **Sandbox tarafı:** proxy TLS isteğini kendi CA'sıyla karşılar ve istemciden parolayı açık ister. İstemci marker'ı yollar. Marker bu host'a bağlıysa ya da onaylıysa devam edilir. Değilse onay kuyruğuna girer ve istemci nedenini söyleyen bir Postgres hatası alır. Marker olmayan parola olduğu gibi kullanılır; store'un bildiği gerçek bir değer açıkta gelirse alarm ve ret.
- **Veritabanı tarafı:** proxy sunucuya kendisi bağlanır ve SCRAM-SHA-256'yı gerçek parolayla yapar. Sunucu TLS sunuyorsa TLS kullanılır. Parolayı açık ya da MD5 ile isteyen sunucuya yalnızca sertifikası doğrulanmış TLS üzerinden cevap verilir: araya giren biri gerçek parolayı isteyip alamaz.
- **Login bitince** iki bağlantı birbirine bağlanır ve byte'lar kopyalanır. Sorgular, prepared statement'lar, binary sonuçlar ve COPY için kod gerekmez.
- **Parolayı host'a bağlama:** bugün yalnızca URL biçimi bağlanıyor (`fsproj.inferBindings`). `Host=...;Password=...` biçimi eklenir (`appsettings.json`). Ayrı satırlardaki `DB_HOST` ve `DB_PASSWORD` bağlanmaz, ilk login'de bir kez onay ister.
- **Kod:** küçük bir paket, yeni bağımlılık yok.

## 4. Bilinen bedeller

- **Veritabanındaki veri sandbox'a açık girer.** Agent bir script yazıp tabloyu ekrana basarsa satırlar modele gider. LLM'e giden istekte yalnızca store'un bildiği değerler maskeleniyor. Kullanıcı belgesine açık yazılmalı: sandbox'a geliştirme ya da test veritabanı bağlanır, gerçek müşteri verisi olan bağlanmaz.
- **Yetkiyi veritabanı kullanıcısı belirler.** Proxy SQL'e bakmaz; agent o kullanıcının yapabildiği her şeyi yapar, `DROP TABLE` dahil.
- **Sorgudaki marker gerçek değere dönmez.** Uygulama `.env`'deki bir API key'i tabloya yazarsa tabloya marker yazılır.
- **`localhost` çalışmaz.** Sandbox'ta `localhost` sandbox'ın kendisi, gateway de loopback'e bağlanmaz. Host makinedeki veritabanı için adres `host.docker.internal` olmalı.
- **Bazı istemci ayarları reddeder:** `channel_binding=require`, yalnızca SCRAM kabul eden istemci, kendi `sslrootcert` dosyasını veren bağlantı (54'ün bu hali).
- **Port-forward ve `ssh -L` üzerinden bağlantı** (57, 120) çözülmez: gateway'e Postgres olarak gelmiyor.

## 5. Ertelenen: sonuçları gizlemek

**Neden ertelendi:** Sonucu okuyan uygulama. `password_hash` marker gelirse login testi geçmez, e-posta marker gelirse uygulama mail atamaz. Gizlenen değerin sorguda geri konması, binary sonuçlar ve COPY için de ayrı kod gerekir. Ad ve adres gibi biçimsiz veriyi dedektörler zaten yakalamaz, SQL yazabilen agent da gizlemeyi aşar (`select reverse(email)`).

**Yeniden açılırsa:** seçenekler bu dosyanın ilk halinde (git geçmişi, "docs: Postgres face design and the decisions it needs").

## 6. Aşamalar

1. **Postgres login'i.** Bitti ölçütü, resmi `postgres` imajına karşı `make live-pg`:
   - marker'lı `DATABASE_URL` ile psycopg, node-postgres ve pgx bağlanıp okuyup yazıyor,
   - bir migration aracı uçtan uca çalışıyor,
   - gerçek parola sandbox'ta ve proxy log'unda yok,
   - yanlış host'a bağlanınca parola gitmiyor, onay bekliyor.
2. **Sıradaki veritabanı,** ihtiyaca göre. Tahmini büyüklük: Redis küçük, MySQL orta, MongoDB orta-büyük, SQL Server büyük.

Testte yalnızca Docker Official imajlar kullanılır (`postgres`, `python`, `node`, `golang`). Her aşamada `docs/use-cases.md` ve `docs/opencode.md` "Known limits" güncellenir.
