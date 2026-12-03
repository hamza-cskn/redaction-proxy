# Veritabanı yüzü (Postgres): tasarım ve kararlar

Son güncelleme: 2026-12-04, `database` dalı. Hiçbiri uygulanmadı. Bu belge karar toplamak için; kod yok.
Senaryo numaraları `docs/use-cases.md` içindeki numaralar. Önceki özet: `docs/open-decisions.md` madde 1 (seçilen yön B: login + sonuç redaksiyonu, önce Postgres).

## 1. Özet

- Sandbox'taki DB parolası marker. Postgres bugün yalnızca ham tünelden geçiyor; marker ile login olmuyor, olsa da satırlar redakte edilmeden modele gidiyor.
- Öneri: gateway Postgres bağlantısını ilk 8 byte'ından tanır ve proxy'deki bir Postgres yüzüne verir. Yüz iki ayrı bağlantı tutar: sandbox'a karşı sunucu, gerçek DB'ye karşı istemci.
- Login: yüz sandbox'taki istemciden parolayı açık ister, istemci marker'ı yollar. Yüz marker'ı çözer, host bağlamasına bakar, gerçek DB'ye SCRAM'i gerçek parola ile kendisi yapar. Parola sandbox'a girmez.
- Sonuç: her satır hücresi HTTP yanıtındaki metin gibi redakte edilir (bilinen değerler + dedektörler + kolon adı ipucu). Sorgudaki marker, kurallar izin verirse gerçek değere çevrilir.
- Dürüst sınır: sonuç redaksiyonu kazayı önler, SQL yazabilen kötü niyetli bir agent'ı durdurmaz (`select reverse(email)`). Müşteri verisi için asıl sınır DB'deki rolün yetkisidir.
- Kapsam: 47-49, 54-56 ve 111'in Postgres kısmı. 57 (port-forward) ve 120 (`ssh -L`) bu işle çözülmez: bağlantı gateway'e Postgres olarak gelmiyor.

## 2. Şu an

`psql "postgresql://app:__redacted_password_x__@db.internal:5432/app"` sandbox'ta çalışınca:

1. Workspace'teki `DATABASE_URL`'de yalnızca parola marker; host, port, veritabanı görünür (`internal/detect/rules.go:433-444`, keyword biçimi için aynı). İç ad stand-in ise gateway gerçek ada çevirir (`internal/gateway/gateway.go:172-203`).
2. URL biçimindeki parola launch'ta host'una bağlanır, pozisyon `auth` (`internal/fsproj/bindings.go:19`, `:255`). Keyword connection string, `.pgpass` ve `PGPASSWORD` için bağlama **yok**: `.pgpass` parolası tespit ediliyor (`internal/detect/formats.go:20`) ama `inferBindings` onu tanımıyor.
3. Gateway host:port'u `allow`'da arar (`gateway.go:141`; `db.internal:5432` biçimi, `internal/gateway/policy.go:30`).
4. `sniff` ilk 8 byte'ı okur (`gateway.go:222-247`). Postgres istemcisi önce konuşur (SSLRequest ya da StartupMessage), 300 ms beklemesi olmaz. İlk byte `0x16` değil, HTTP metodu değil: `KindRaw`.
5. Strict'te `KindRaw` yalnızca `uninspected` host'a gider; değilse bağlantı kapatılır, yalnızca proxy log'una yazılır (`gateway.go:147-151`). İstemci "server closed the connection unexpectedly" görür, nedenini görmez.
6. Host `uninspected` ise `tunnel` byte'ları iki yönde kopyalar (`gateway.go:301-320`). TLS uçtan uca istemci ile sunucu arasında. Sunucu SCRAM ister, istemci marker'dan türetilmiş kanıt yollar, login başarısız.
7. Parolasız (`trust`) ya da parolası tespit edilmemiş bir DB'de (kullanıcı adıyla aynı parola alınmıyor, `internal/detect/url.go:240-246`) login olur; sonuçlar redakte edilmeden sandbox'a gelir. LLM yolundaki redaksiyon ayrı bir katman; sandbox'taki dosyaya yazılan sonuç gerçek değerdir.

Ek durum: sandbox imajında `psql` yok (`deploy/opencode.Dockerfile:77-78`). `-sandbox-base` ile kullanıcının imajı ya da sandbox'ta paket kurulumu gerekir.

## 3. Önerilen mimari (Postgres)

**Yönlendirme.** Yeni adres ya da port yok. Sandbox DB'nin adını/stand-in'ini çevirir, paket gateway'e düşer, gateway gerçek hedefi bugünkü gibi bulur. `sniff` ilk 8 byte'ta SSLRequest (80877103), GSSENCRequest (80877104), CancelRequest (80877102) ya da 3.x StartupMessage görürse yeni tür: `KindPostgres`. Bu tür `uninspected` istemez, Postgres yüzüne verilir (`gateway.Inspector` gibi ikinci bir kanca; `internal/app/app.go:322-324`'te bağlanır). Host `uninspected` ise bugünkü ham tünel kalır (kullanıcının bilerek açtığı kaçış yolu).

**Sandbox tarafı TLS.** SSLRequest'e `S`, sonra proxy CA'sından o ad için leaf (HTTPS ile aynı, `internal/egress/egress.go:115-149`). GSSENCRequest'e `N`. TLS'siz StartupMessage de kabul: hat sandbox ile proxy arasında, üzerinden marker geçiyor.

**Sandbox tarafı login.** Yüz `AuthenticationCleartextPassword` yollar. İstemci `PasswordMessage` ile elindekini yollar:
- Kayıtlı marker: çözülür, `rules.marker(değer, host, auth)` sorulur (`internal/egress/rules.go:201-213`). Bağlıysa ya da onaylıysa devam; değilse onay kuyruğa girer, istemciye "console onayı bekliyor" diyen ErrorResponse.
- Marker değil, store'un bilmediği bir değer: sandbox'ın kendi parolası, olduğu gibi kullanılır.
- Store'un bildiği gerçek değer açıkta: alarm ve ret (HTTP ile aynı kural).

**Upstream TLS ve login.** Proxy gerçek DB'ye kendi bağlanır, SSLRequest yollar; sunucu `S` derse TLS, sertifika sistem kökleri + `-upstream-ca-file` ile doğrulanır (`egress.go:265-277` ile aynı havuz). Sonra StartupMessage (istemcinin `user`, `database`, seçenekleri aynen). Sunucunun istediğine göre: SCRAM-SHA-256 (sunucu sunuyorsa `-PLUS`, `tls-server-end-point` ile), MD5, cleartext. Hangi koşulda hangisine izin verildiği karar 6.
Login bitince sunucunun `ParameterStatus`, `BackendKeyData`, `ReadyForQuery` mesajları istemciye geçer. CancelRequest ayrı bağlantıdır: aynı host'a olduğu gibi iletilir.

**Mesajlar.** Yüz mesajları çerçeve çerçeve okur ve yeniden yazar (uzunluklar değişir).

| Mesaj | Yön | Yapılan |
|---|---|---|
| Query, Parse (sorgu metni) | → DB | Marker ve stand-in aranır. Yalnızca tek tırnaklı düz string literal içindeyse geri konur (`'` ikilenir). Başka yerde (tanımlayıcı, `E''`, `$$`, yorum) ret. Açıkta bilinen değer: alarm, ret. |
| Bind (parametreler) | → DB | Metin parametre ve metin türünde binary parametre: değer baştan sona marker ise geri konur, kaçış gerekmez. Başka binary parametre içinde marker: ret. |
| RowDescription | → sandbox | Kolon adı, tablo OID'si, tür OID'si ve biçim okunur, DataRow için saklanır. Adlar bilinen değer için taranır. |
| DataRow, metin biçimi | → sandbox | Her hücre: kolon adı anahtar olarak `RedactField` (`internal/detect/detect.go:255`), origin = bu host. |
| DataRow, binary biçimi | → sandbox | Karar 4. |
| CopyData | iki yön | Karar 4. |
| ErrorResponse, NoticeResponse | → sandbox | Metin alanları (mesaj, detail, hint, where, sorgu) redakte: "Key (email)=(...) already exists" veri taşır. |
| NotificationResponse | → sandbox | Payload metin olarak redakte. |
| ParameterStatus, CommandComplete, ReadyForQuery, diğerleri | → sandbox | Olduğu gibi. |

**Reddedilenler.** Replication bağlantısı (`replication=` startup parametresi, CopyBoth), FunctionCall (`F`, libpq large object çağrıları), binary COPY, GSS şifreleme, doğrudan TLS (`sslnegotiation=direct`, PG17+: ilk byte `0x16` olduğu için HTTPS yüzüne düşer ve kopar). Her ret istemciye nedenini söyleyen bir ErrorResponse ile biter, sessiz kapanma yok.

**Kod.** Yeni paket (`internal/pgface`). Bağımlılık eklenmez: `go.mod`'da yalnızca `x/crypto` ve `x/sys` var; mesaj kodlayıcı ve SCRAM elle yazılır (25 kadar mesaj türü, uzunluk önekli).

## 4. Kararlar

### 4.1 Sonuçlarda ne hassas sayılır (en büyük karar)

**Şu an:** Ham tünelde hiçbir şey redakte edilmiyor. HTTP yanıtlarında bilinen değerler + dedektörler çalışıyor (token, parola hash'i, e-posta, telefon, IP, iç host adı).

**Sorun:** Satırlarda iki ayrı şey var: sırlar (`api_keys.token`, `users.password_hash`) ve müşteri verisi (ad, adres, sipariş). Dedektörler ilkini ve biçimi belli kişisel veriyi yakalar; "Ayşe Yılmaz" ya da bir adres hiçbir dedektöre takılmaz.

**Seçenekler:**
- **A. Bilinen değerler + mevcut dedektörler + kolon adı ipucu.** Kolon adı `password`, `token`, `secret`, `key` ile bitiyorsa hücre bütün olarak sır (env çiftlerindeki kuralın aynısı). Artısı: yeni kavram yok, kullanıcı bir şey yazmıyor, HTTP ile aynı davranış. Eksisi: biçimsiz müşteri verisi (ad, adres, not alanı) açık geçer; kolon adı `select token as x` ile değişir.
- **B. A + policy'de kolon kuralları** (`"redact_columns": ["users.full_name", "*.address"]`): eşleşen hücre bütün olarak marker. Artısı: kullanıcı kendi PII kolonlarını kapatır. Eksisi: kullanıcı şemayı bilip yazmak zorunda; tablo adı için proxy'nin OID'den ad çözmesi gerekir (upstream'e kendi sorgusu); alias ve ifade ile (`substr(full_name,1,50)`) aşılır.
- **C. Sayı, tarih, boolean, uuid dışındaki her hücre marker.** Artısı: hiçbir şey kaçmaz. Eksisi: agent veriyi göremez, hata ayıklayamaz; store satır sayısı kadar büyür. Kullanılabilir değil.
- **D. Proxy'de yalnızca bilinen değerler.** Artısı: en hızlı, false positive yok. Eksisi: DB'nin kendi ürettiği sırlar (token tablosu) açık geçer.

**Öneri: A.** B'yi yalnızca kullanıcı "şu kolonlar kapansın" derse, kolon adı ile (tablo adı çözmeden) eklemek. Hangisi seçilirse seçilsin belgeye şu yazılmalı: SQL yazabilen agent redaksiyonu ifadeyle aşabilir (`reverse`, `encode(...,'hex')`, `substr`), o yüzden müşteri verisinin sınırı DB rolüdür: PII kolonlarına `SELECT` yetkisi olmayan bir rol ya da view. Kubernetes için bugün söylenen şeyin aynısı ("Use a read-only account", `docs/opencode.md`).

### 4.2 Sorgudaki marker

**Şu an:** HTTP'de marker yalnızca bağlı olduğu host ve alana onaysız gider; diğeri onay bekler. Kişisel veri (e-posta, telefon) hiçbir yere geri konmaz (`rules.go:202-204`). DB'de geri koyma yok.

**Sorun:** Agent `select email from users` ile marker alır, sonra `where email = '<marker>'` yazar. Bugünkü kuralla bu ret: kişisel veri geri konmuyor. `UPDATE config SET api_key='<marker>'` içinse marker o DB'ye bağlı değil, onay bekler.

**Seçenekler:**
- **A. HTTP kuralı aynen.** Bağlı ya da onaylı değer geri konur, kişisel veri asla. Artısı: tek kural. Eksisi: agent DB'den okuduğu e-postayı aynı DB'de sorgulayamaz; günlük hata ayıklama kırılır.
- **B. A + "geldiği yere geri":** değer bu DB host'unun yanıtından öğrenildiyse (origin = host) o host'a sorgu ve parametrede onaysız geri konur, kişisel veri dahil. Başka kaynaktan gelen değer (`.env`'deki Stripe key'i) onay bekler. Artısı: okuduğunu yazabilir, veri zaten o DB'de. Eksisi: kişisel veri kuralına ilk istisna; aynı host'taki başka bir veritabanına/tabloya da gidebilir (bağlama host düzeyinde).
- **C. Sorguda marker her zaman ret.** Artısı: en basit, SQL'e değer enjekte etme riski yok. Eksisi: marker'lı satırla hiçbir yazma/filtreleme yapılamaz.

**Öneri: B.** Geri koyma yalnızca tek tırnaklı düz literal ve bind parametresinde; başka her konumda ret (SQL enjeksiyonu: gerçek değerdeki `'` sorguyu bozmasın).

### 4.3 Yazma işlemleri ve DDL

**Şu an:** Proxy'de SQL isteği için politika yok (`docs/opencode.md` Known limits). Kubernetes'te de yok.

**Sorun:** Gözetimsiz agent gerçek parola ile login olunca `DROP TABLE` da çalıştırabilir.

**Seçenekler:**
- **A. Proxy karışmaz, yetkiyi DB rolü belirler.** Artısı: kod yok, atlatılamaz (sunucu uygular), Kubernetes ile tutarlı. Eksisi: kullanıcı dar bir rol hazırlamak zorunda; hazırlamazsa agent her şeyi yapar.
- **B. Salt okunur mod:** yüz startup'ta `default_transaction_read_only=on` verir. Artısı: tek satır, kazayı önler. Eksisi: güvenlik sınırı değil, agent `SET` ile kapatır; `SET`'i engellemek SQL ayrıştırmak demek. Migration (55) çalışmaz.
- **C. Yazma ve DDL için console onayı.** Artısı: kullanıcı görür. Eksisi: SQL sınıflandırıcı gerekir (fonksiyon içinden yazma, `SELECT nextval`); gözetimsiz koşu her yazmada durur.

**Öneri: A.** B ancak kullanıcı isterse, host başına policy seçeneği olarak ve "kazaya karşı" diye belgelenerek.

### 4.4 Binary sonuçlar ve COPY

**Şu an:** Yok.

**Sorun:** psql, psycopg2 ve node-postgres metin ister. pgx, asyncpg, npgsql (`dotnet ef`), tokio-postgres/sqlx (Prisma) binary ister: 55'in çoğu binary'ye bağlı. Binary hücre türe göre kodlu; `pg_dump` (49) verinin tamamını COPY ile çeker.

**Seçenekler (binary DataRow):**
- **A. Türe göre:** metin türleri (`text`, `varchar`, `bpchar`, `name`, `json`, `jsonb`) binary'de de düz metin, redakte edilir. Sabit biçimli türler (sayı, tarih, bool, uuid) olduğu gibi geçer. Kalanı (`bytea`, dizi, composite, eklenti türleri) yalnızca bilinen değer için taranır; bulunursa sorgu hata ile biter. Artısı: binary istemciler çalışır, yaygın türler tam redakte. Eksisi: `text[]` içindeki bilinmeyen bir sır geçer; bilinen bir sır varsa sorgu kırılır.
- **B. Binary'yi reddetmek.** Artısı: basit. Eksisi: pgx, npgsql, asyncpg, Prisma hiç çalışmaz.
- **C. Dizi ve composite'i de açıp yeniden kodlamak.** Artısı: tam. Eksisi: tür başına kod; sonraya bırakılabilir.

**Seçenekler (COPY):**
- **A. Metin/CSV `COPY TO STDOUT` satır akışı olarak redakte** (`lineStream`, `internal/egress/response.go:532`); `COPY FROM STDIN`'de marker 4.2 kuralıyla geri konur; binary COPY ret. Artısı: `\copy` ve `pg_dump` çalışır. Eksisi: `pg_dump` çıktısı marker'lı olur; gerçek yedek değildir, aynı DB'ye restore ancak geri koyma izni olan değerler için tam olur.
- **B. COPY'yi reddetmek.** Artısı: iş yok. Eksisi: 49 ve `\copy` çalışmaz.

**Öneri:** binary için A (C ihtiyaç çıkarsa), COPY için A. Belgeye: "gerçek yedek host'ta alınır".

### 4.5 Bağlantı nasıl tanımlanır

**Şu an:** Kullanıcı `allow`'a `db.internal:5432` yazar; ham tünel için ayrıca `uninspected`.

**Sorun:** Yeni bir ayar bloğu sürtünme. Öte yandan keyword connection string, `.pgpass` ve `PGPASSWORD` parolası hiçbir host'a bağlı değil: her biri ilk login'de onay ister.

**Seçenekler:**
- **A. Yeni ayar yok.** `allow`'daki host:port'a gelen bağlantı ilk byte'larından Postgres ise yüze gider. Artısı: bugünkü policy yeter, port fark etmez. Eksisi: host başına seçenek (TLS, salt okunur) koyacak yer yok.
- **B. Policy'de `databases` bloğu** (`{"host": ..., "port": ..., "tls": ..., "read_only": ...}`). Artısı: seçenekler açık. Eksisi: yeni şema, herkes yazmak zorunda.
- **C. A + launch workspace'te bulduğu connection string'lerin host:port'unu `allow` için önerir** (kubeconfig'teki tek soru gibi, `internal/launch/autodetect.go`). Artısı: kullanıcı hiçbir şey yazmaz. Eksisi: workspace'teki her DSN gerçek DB olmayabilir (prod'u da önerir).

**Öneri: A ile başlamak.** Ayrıca bağlamayı genişletmek: keyword connection string (`Host=...;Password=...`) ve `.pgpass` satırı da host'una bağlansın (`inferBindings`'e iki biçim). `PGPASSWORD` bağlanamaz (yanında host yok), bir kez onay ister. `databases` bloğu ancak 4.3-B ya da 4.6-B seçilirse gerekir.

### 4.6 Upstream TLS ve channel binding

**Şu an:** HTTPS'te proxy gerçek sunucuyu sistem kökleri + `-upstream-ca-file` ile doğruluyor, doğrulanmayan bağlantı kurulmuyor. DB için yok.

**Sorun:** Resmi `postgres` imajında TLS kapalı. Debian paketinde self-signed sertifika ile açık. RDS'in CA'sı sistem köklerinde yok. "Hep doğrula" bunların üçünde de ilk denemede başarısız olur; kullanıcının kendi `psql`'i (libpq varsayılanı `prefer`) üçünde de çalışır.

**Seçenekler:**
- **A. Hep TLS + doğrulama; host başına policy ile gevşetme.** Artısı: HTTPS ile aynı sıkılık. Eksisi: yerel ve on-prem DB'lerin çoğu için ayar ya da CA dosyası; 4.5-B'yi zorunlu kılar.
- **B. Sunucu TLS sunuyorsa TLS; sertifika doğrulanırsa her login yöntemi serbest. Doğrulanmazsa ya da TLS yoksa yalnızca SCRAM** (TLS'te `-PLUS`: sunucunun sertifikasına bağlı, araya giren kanıtı üretemez), cleartext ve MD5 ret. Console'a host başına bir kez not. Artısı: ayarsız çalışır, gerçek parola hiçbir koşulda hatta çıkmaz. Eksisi: TLS'siz hatta sorgu ve veri açık gider (kullanıcının bugünkü `psql`'i ile aynı); MD5 kullanan eski sunucu doğrulanmış TLS ister.
- **C. libpq `prefer` aynen, her yöntem serbest.** Artısı: her yerde çalışır. Eksisi: araya giren biri cleartext isteyip gerçek parolayı alır. Kabul edilemez.

**Öneri: B.**

Sandbox tarafı ayrı küçük konu: `sslmode=verify-full` kullanan libpq sistem köklerine değil `~/.postgresql/root.crt`'ye ya da `sslrootcert=` dosyasına bakar. Launcher sandbox'ta `PGSSLROOTCERT`'i proxy CA paketine ayarlarsa (bugün ayarlanmıyor, `internal/launch/sandbox.go:104-105`) dosya vermeyen istemci çalışır. Connection string'te `sslrootcert=ca.crt` yazıyorsa (54) workspace'teki dosya proxy CA'sı değil, doğrulama başarısız: 116'daki `--cacert` ile aynı açık konu.

### 4.7 Sandbox tarafında login yöntemi

**Şu an:** Yok.

**Sorun:** Yüz hangi parolanın kullanılacağını bilmek zorunda. Aynı host'ta birden çok kullanıcı ve parola olabilir; bağlama kullanıcı adını tutmuyor.

**Seçenekler:**
- **A. Cleartext istemek.** İstemci marker'ı kendisi yollar, tahmin gerekmez. Artısı: en az kod, HTTP'deki "marker'ı gör, çöz" ile aynı. Eksisi: `require_auth=scram-sha-256` ya da `channel_binding=require` yazan istemci cleartext'i reddeder (libpq 16+, JDBC'de seçenek; varsayılan değil).
- **B. Yüz SCRAM sunucusu olur,** istemcinin kanıtını o host'a bağlı marker'ların her biriyle dener. Artısı: yukarıdaki istemciler de çalışır (channel binding proxy'nin kendi leaf'ine). Eksisi: daha çok kod; yalnızca bağlı marker'lar denenebilir, onaylı/bağsız marker bulunamaz.

**Öneri: A.** B, gerçek bir istemci takılırsa.

### 4.8 Kapsam: hangi istemciler

**Şu an:** Hiçbiri.

**Seçenekler:**
- **A. Önce metin yolu:** psql, libpq sürücüleri (psycopg2/3, `pg` gem), node-postgres. 47, 48, 54, 56, 111 ve alembic. Sonra binary: pgx, JDBC, npgsql, asyncpg, Prisma (55'in kalanı). Sonra COPY (49).
- **B. Hepsi tek seferde.** Eksisi: ilk kullanılabilir sürüm gecikir, hata yüzeyi büyük.

**Öneri: A.** Her istemci canlı harness'ta bir kez denenmeden "çalışıyor" yazılmaz.

### 4.9 Diğer protokoller (MySQL, MongoDB, Redis, MSSQL)

**Şu an:** Ham tünel, yalnızca `uninspected` host'a; değilse sessizce kapanıyor.

**Seçenekler:**
- **A. Postgres bitene kadar olduğu gibi.** Artısı: iş yok. Eksisi: 50-53 çalışmıyor; agent kapanma nedenini görmüyor.
- **B. Ortak bir "DB yüzü" çatısı kurup hepsini sıraya koymak.** Eksisi: protokoller birbirine benzemiyor (MySQL'de sunucu önce konuşur, Mongo'da cleartext login yok, TDS TLS'i kendi çerçevesine sarar); tek örnekle çatı spekülasyon olur.

**Öneri: A.** Sıra Postgres'in 2. aşamasından sonra, kullanıcının gerçek ihtiyacına göre seçilir. Tahmini büyüklük: Redis küçük (AUTH parolayı açık yollar), MySQL orta, MongoDB orta-büyük, MSSQL büyük.

## 5. Test planı

- **Birim testleri (`internal/pgface`):** sahte Postgres sunucusu (aynı paketteki kodlayıcıyla, bellekte). Login: marker bağlı / bağsız (onay kuyruğu) / açıkta bilinen değer (alarm) / bilinmeyen parola; upstream cleartext, MD5, SCRAM, SCRAM-PLUS, doğrulanmamış TLS'te cleartext reddi. SCRAM için RFC 7677 test vektörü. Mesajlar: simple ve extended query, hücre redaksiyonu, kolon adı ipucu, NULL ve boş hücre, parçalı gelen çerçeve, büyük satır, ErrorResponse. Geri koyma: literal içinde, `'` içeren değer, literal dışında ret, bind parametresi. Reddedilenlerin her biri.
- **Gateway testi:** SSLRequest ve StartupMessage `KindPostgres`; `uninspected` host'ta ham tünel aynen; başka ham TCP eskisi gibi kapanıyor.
- **Canlı harness (`tools/live/pg`, `make live-pg`):** diğer harness'lar gibi gerçek launcher + resmi `postgres` imajı (Docker Official). İki sunucu: SCRAM parolalı ve `trust`. İstemciler sandbox'ta: `postgres` imajından `psql`/`pg_dump`; `python` imajında psycopg; `node` imajında `pg`; `golang` imajında pgx (binary). Kontroller: `.env`'deki marker'lı `DATABASE_URL` ile login; sırlı bir tablo okununca çıktıda gerçek değer yok; marker ile `UPDATE` sonrası DB'de gerçek değer var (host'tan doğrulanır); proxy log'unda değer yok. Hiçbir imaj kendiliğinden çekilmez; eksikse koşu atlanır.
- **TestServices'ten (`origin/archive/linux-sandbox`, `internal/launch/e2e_services_test.go`) geri alınacaklar:** "postgres without a password" (trust, ulaşım), "postgres with the password from .env" (o gün `Wrong` diye işaretliydi, artık geçmeli), "logs hold no values". O test `pgvector/pgvector` imajını kullanıyordu; resmi `postgres` ile değişir.
- **Geri alınmayanlar:** MongoDB ve SQL Server durumları (4.9), Grafana ve Meilisearch (HTTP; imajları Docker Official değil, tek seferlik izin gerekir). Meilisearch hex key kaçağı bu işin parçası değil, `open-decisions.md`'de kalır.

## 6. Aşamalar

1. **Login + metin sonuç (psql).** `KindPostgres`, iki taraflı TLS, cleartext isteme, upstream SCRAM/-PLUS, simple query, metin DataRow ve ErrorResponse redaksiyonu. Sorguda marker: ret. Bitti: `make live-pg`'de marker'lı `DATABASE_URL` ile `psql -c "select ..."` çalışıyor, sırlı tabloda gerçek değer çıkmıyor; 47, 48 ✅.
2. **Extended query + geri koyma.** Parse/Bind/Execute, bind parametresinde ve literal içinde marker (4.2), keyword DSN ve `.pgpass` bağlaması, upstream MD5/cleartext (4.6). Bitti: psycopg ve node-postgres ile oku-yaz turu; 100 bin satırlık e-posta tablosunda süre ve store büyümesi ölçülmüş; 54, 56, 111 ✅.
3. **Binary sonuçlar.** 4.4-A. Bitti: pgx ve npgsql ile aynı tur; bir migration aracı (alembic ya da `dotnet ef`) uçtan uca; 55 ✅.
4. **COPY.** Metin/CSV iki yön. Bitti: `\copy` ve `pg_dump` çalışıyor, çıktıda gerçek değer yok; 49 ⚠️ (marker'lı dump).
5. **Sonraki protokol** (4.9), ayrı karar.

Her aşama sonunda `docs/use-cases.md` ve `docs/opencode.md` "Known limits" güncellenir.

## 7. Riskler

- **Redaksiyon SQL ile aşılır.** `encode`, `reverse`, `substr`, şifreleme fonksiyonları. Kazara sızıntıyı önler, kasıtlıyı değil. Bunu belgede açık yazmamak yanlış güven verir.
- **Biçimsiz müşteri verisi açık geçer** (4.1-A). Ad, adres, serbest metin.
- **Store ve hız.** Satırdan bulunan her yeni değer store'a yazılıyor (`detect.go:367-386`) ve store değiştikçe bilinen değer eşleyicisi baştan kuruluyor (`internal/detect/known.go:57-66`). E-posta dolu büyük bir tabloda bu kareyle büyür. Ölçülmedi; 2. aşamanın bitti ölçütünde.
- **False positive veriyi bozar.** Bir hücre yanlışlıkla marker olursa agent yanlış veriyle çalışır; marker'lı satırı geri yazarsa ve geri koyma reddedilmezse DB'ye marker metni yazılır. 4.2'deki ret kuralı bunu daraltır, sıfırlamaz (bağsız marker onay kuyruğunda bekler, kullanıcı onaylarsa doğru değer gider).
- **Protokol yüzeyi.** Elle yazılmış kodlayıcı güvenilmeyen girdi (sandbox) ve gerçek sunucu arasında. Pipeline modu, büyük satırlar (1 GB'a kadar hücre), protokol 3.2 (PG18, uzun cancel key) için sınır ve test gerekir.
- **TLS'siz upstream'de veri açık** (4.6-B). Parola çıkmaz, sorgu ve satırlar çıkar.
- **Görünmezlik tam değil.** `sslrootcert` dosyası veren, `channel_binding=require` ya da doğrudan TLS isteyen istemci çalışmaz; hata mesajı nedenini söyler ama agent'ın ayarı değiştirmesi gerekir.
- **`uninspected` kaçış yolu.** DB host'u `uninspected`'te kalırsa yüz devreye girmez, bugünkü redaksiyonsuz tünel sürer. Belgede söylenmeli.
