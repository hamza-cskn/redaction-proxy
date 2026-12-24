# Veritabanı desteği: sandbox'taki uygulama için login

Son güncelleme: 2026-12-16. Postgres, Redis ve MySQL/MariaDB login'i yazıldı (PR #7, 2026-12-09). SQL Server ve MongoDB yok.
Senaryo numaraları `docs/use-cases.md` içindeki numaralar.

## 1. Kararlar

Kullanıcı kararları, 2026-12-07:

- **Agent'ın veritabanına sorgu atması bizim işimiz değil.** Kullanıcıya önerilen yol kendi MCP server'ı. MCP server yazmıyoruz, yönetmiyoruz.
- **Biz yalnızca sandbox'ta çalışan uygulamayı destekliyoruz:** uygulamanın kendi bağlantısı, migration'lar, entegrasyon testleri (54-56, 111).
- **Proxy şimdilik yalnızca login'i yapar.** Parola sandbox'a girmez. Login'den sonrası olduğu gibi geçer, sonuçlar gizlenmez.
- **Sonuçları gizlemek ertelendi** (bölüm 5).
- **Fazla soyutlama yok.** Gerçekten ortak olan kod paylaşılabilir (marker çözme, host bağlaması, onay, TLS). Protokole özel kısım o veritabanına göre yazılır ve optimize edilir; hepsini tek kalıba sokan bir katman kurulmaz.

## 2. Ne yazıldı

Uygulama `DATABASE_URL=postgres://app:__redacted_password_x__@db.internal:5432/app` ile bağlanınca proxy login'i gerçek parolayla kendisi yapıyor, sonrasını olduğu gibi geçiriyor. Parola sandbox'a hiç girmiyor. Host `allow`'da portuyla ve `uninspected`'te olmalı. Kullanım ve sınırlar `docs/opencode.md` içinde, her veritabanının kendi bölümünde.

- **Postgres** (`internal/postgres`): proxy sunucuya SCRAM-SHA-256 ile giriyor. Parolayı açık ya da MD5 ile isteyen sunucuya yalnızca sertifikası doğrulanmış TLS üzerinden cevap veriyor. `make live-pg`.
- **Redis** (`internal/redis`): `AUTH` ve `HELLO ... AUTH` içindeki marker'ın yerine gerçek parola konuyor. TLS'siz bağlantıda da bağlı ya da onaylı host'a gidiyor, çünkü iç Redis sunucularında çoğunlukla TLS yok (kullanıcı kararı, 2026-12-07). Yanıtlarda parola görünürse bağlantı kapanıyor (`CONFIG GET requirepass`). `make live-redis`.
- **MySQL ve MariaDB** (`internal/mysql`): istemci parolayı yollamıyor, nonce ile scramble'ını yolluyor. Proxy marker'ı scramble'ından tanıyıp sunucuya gerçek parolanınkini veriyor. `caching_sha2_password` parolanın kendisini isterse yalnızca TLS içinde veriliyor, sertifika doğrulanmasa da (kullanıcı kararı, 2026-12-08). `COM_CHANGE_USER` olmuyor. `make live-mysql`.
- **Ortak kısım** (`internal/dblogin`): marker'ı çözme, host bağlaması ve onay. Protokole özel kod her veritabanının kendi paketinde.
- **Parolayı host'a bağlama:** URL biçimi (`postgres://`, `redis://`, `mysql://`), Go'nun MySQL sürücüsünün biçimi (`app:...@tcp(host:3306)/db`) ve `Host=...;Password=...` / `Server=...;Pwd=...` biçimi bağlanıyor. Ayrı satırlardaki `DB_HOST` ve `DB_PASSWORD` da, aynı nesnedeki `host` ve `password` da bağlanıyor, ama yalnızca veritabanı login'i için (`store.Login`, 2026-12-23). Aynı dosyanın adıyla gösterdiği parola da öyle (`POSTGRES_PASSWORD=...` ve `postgres://app:${POSTGRES_PASSWORD}@host/db`; compose dosyasında değer yanındaki `.env`'den geliyor). Adresi ya da bu satırlardan birini sandbox yazdıysa bağlanmıyor. Şüphede kalan (iki host, iki değer, ayrı dosyalar) eskisi gibi ilk login'de bir kez onay istiyor.

## 4. Bilinen bedeller

- **Veritabanındaki veri sandbox'a açık girer.** Agent bir script yazıp tabloyu ekrana basarsa satırlar modele gider. LLM'e giden istekte yalnızca store'un bildiği değerler maskeleniyor. README ve `docs/opencode.md` bunu açık yazıyor: sandbox'a geliştirme ya da test veritabanı bağlanır, gerçek müşteri verisi olan bağlanmaz.
- **Yetkiyi veritabanı kullanıcısı belirler.** Proxy SQL'e bakmaz; agent o kullanıcının yapabildiği her şeyi yapar, `DROP TABLE` dahil.
- **Sorgudaki marker gerçek değere dönmez.** Uygulama `.env`'deki bir API key'i tabloya yazarsa tabloya marker yazılır.
- **`localhost` çalışmaz.** Sandbox'ta `localhost` sandbox'ın kendisi, gateway de loopback'e bağlanmaz. Host makinedeki veritabanı için adres `host.docker.internal` olmalı.
- **Bazı istemci ayarları reddeder:** `channel_binding=require`, yalnızca SCRAM kabul eden istemci, kendi `sslrootcert` dosyasını veren bağlantı (54'ün bu hali).
- **Port-forward ve `ssh -L` üzerinden bağlantı** (57, 120) çözülmez: gateway'e Postgres olarak gelmiyor.

## 5. Ertelenen: sonuçları gizlemek

**Neden ertelendi:** Sonucu okuyan uygulama. `password_hash` marker gelirse login testi geçmez, e-posta marker gelirse uygulama mail atamaz. Gizlenen değerin sorguda geri konması, binary sonuçlar ve COPY için de ayrı kod gerekir. Ad ve adres gibi biçimsiz veriyi dedektörler zaten yakalamaz, SQL yazabilen agent da gizlemeyi aşar (`select reverse(email)`).

**Yeniden açılırsa:** seçenekler bu dosyanın ilk halinde (git geçmişi, "docs: Postgres face design and the decisions it needs").

## 6. Sırada ne var

- **MongoDB.** Kullanıcı istiyor. Önce tek sunuculu `mongodb://` (Docker'da), Atlas ve replica set sonra. Hangisiyle başlanacağı kullanıcıdan bekleniyor.
- **SQL Server.** En büyük iş. İstek olursa.
- **`COM_CHANGE_USER`** (MySQL): bilinen eksik, `make live-mysql` içinde KNOWN GAP.

Testte yalnızca Docker Official imajlar kullanılır. Her veritabanında `docs/use-cases.md` ve `docs/opencode.md` "Known limits" güncellenir.
