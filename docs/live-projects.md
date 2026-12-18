# Canlı projeler: gerçek projeler sandbox'ta takılmadan açılıyor mu

2026-12-18, `live-projects` dalı. GitHub'dan seçilmiş 8 açık kaynak uygulama, kendi veritabanları ve sahte sırlarıyla, önce proxy'siz, sonra redaction proxy ile açıldı. Amaç: nerede takıldığımızı bulmak, takılanı düzeltmek, sayıyla göstermek.

## Nasıl ölçüldü

- **Projeler** sığ klonlandı ve hiçbiri Mac'te çalıştırılmadı: her komut container içinde. Servisler Docker Official imajlarından (postgres, mysql, redis, mongo).
- **Sırlar** her koşuda üretiliyor: DB parolaları, JWT/uygulama anahtarları, Stripe, AWS, GitHub, SendGrid biçiminde anahtarlar. Kullanıcının yazacağı gibi `.env`, `conf/app.ini`, `config/database.yml` dosyalarına konuyor.
- **Proxy'siz koşu:** sandbox'ın taban imajı (`redactproxy-opencode-base:2.2.7`) ve aynı araç satırları, aynı kullanıcı (uid 501), servislerle aynı ağda, proxy yok. Projenin kendi derdini ayırmak için.
- **Proxy ile koşu:** `discover`, sonra `redactproxy launch`'un kodu (`tools/live/launch`), policy'de veritabanı host'ları (`allow` + `uninspected`), gerekirse `-sandbox-dockerfile`. Agent yerine betik: kurulum, migration, sunucuyu başlatma, sunucuya istek (okuma ve yazma).
- **Konsol:** bir adım düşünce betik kullanıcının yapacağını yapıyor ve sayıyor: bekleyen onayı `approve`, engellenen host'u `allow`, hata mesajındaki marker gizli değilse `fp`. Konsolun sormadığı hiçbir şeyi onaylamıyor.
- **Servis adları** `db.rplive.internal` gibi, bir geliştirme sunucusu gibi. Projenin Compose adı (`db`) ile denendiğinde launch hiç açılmıyor (açık sorun 1).
- **Sızıntı kontrolü:** üretilen her sır; sandbox'ın dosyalarında (`/workspace`, `/home/sandbox`, `/tmp`), süreçlerin ortam ve komut satırlarında, her adımın çıktısında ve proxy logunda aranıyor.

## Sonuç

Proxy'li sütunda "önce" ilk koşudur, "sonra" bu daldaki düzeltmelerden sonraki son koşu. Elle adım: policy ve `-sandbox-dockerfile` dahil, kullanıcının yaptığı her şey. Süre, adımların toplamı; launch ayrıca 11-69 sn sürdü (sandbox imajı her yeni projede kuruluyor: araç satırları CA katmanından sonra geldiği için cache'ten gelmiyor).

| Proje | Yığın | Proxy'siz | Proxy ile, önce | Proxy ile, sonra | Elle adım (sonra) | Adımlar sn (proxy'siz / proxy) |
|---|---|---|---|---|---|---|
| django-on-docker | Django, Postgres | açıldı | migrate'te takıldı: örnek dosyadaki `hello_django` her yerde gizli | açıldı | 4: policy, `approve` 1, `fp` 2 | 14 / 36 |
| microblog | Flask, Postgres, Redis | açıldı | açıldı | açıldı | 1: policy | 29 / 34 |
| node-express-boilerplate | Express, MongoDB | açıldı | install'da takıldı: npm 13 dk sürünüp düştü | start'ta takıldı: MongoDB login'i (desteklenmiyor) | 3: policy, `fp` 1, `allow` 1 (SMTP, yine engelli) | 106 / 100 |
| node-express-realworld | Express, Prisma, Postgres | açıldı | generate'te takıldı: Prisma motoru, 502 | açıldı | 1: policy | 38 / 47 |
| go-gin-example | Go, MySQL, Redis | açıldı | build'de takıldı: `vendor/` harf farkı (açık sorun 7) | açıldı (`-mod=mod`) | 3: policy, `-sandbox-dockerfile`, `approve` 1 | 19 / 31 |
| spring-petclinic | Spring Boot, Postgres | açıldı | build'de takıldı: Java'da CA yok (PKIX) | açıldı | 4: policy, `-sandbox-dockerfile`, `fp` 1, `approve` 1 (betik 5 `allow` daha yaptı, Maven'ın denediği aynalar, gerekmiyordu) | 132 / 181 |
| laravel-realworld | Laravel 8, MySQL | açıldı | install'da takıldı: `self.version`, `file` | install'da takıldı: aynı (detect FP 2, 3) | 6: policy, `-sandbox-dockerfile`, `fp` 2, `approve` 1, `allow` 1 | 34 / 84 |
| codetriage | Rails 8, Postgres, Redis | açıldı | install'da takıldı: bundler 5 dk'da tek gem kurmadı, proxy %100 CPU | install'da takıldı: sürümler IP stand-in (detect FP 1) | policy, `-sandbox-dockerfile`, `approve` 4 (her deneme sürüm adresli URL'ler için yeni onay); 3. denemede 15 dk sonra durduruldu | 70 / - |

Özet: 8 projeden 8'i proxy'siz açılıyor. Proxy ile ilk koşuda **1**'i açıldı (microblog), düzeltmelerden sonra **5**'i açılıyor. Takılan 3 projenin hepsi detector false positive'i (laravel, codetriage) ya da desteklenmeyen MongoDB (boilerplate) yüzünden.

**Son koşunun kodu:** `98de9c4` ve bu dalın o anki çalışma ağacı. Proxy imajı, detect üzerinde çalışan agent'ın commit edilmemiş değişiklikleriyle kuruldu. Sonradan gelen launch commit'leri (preflight, `-home-credentials`, `redactproxy tui`) bu tabloyu ölçmedi; harness preflight'tan geçmiyor, `launch.Launch`'ı doğrudan çağırıyor.

**Sızıntı:** hiçbir koşuda üretilen sırların hiçbiri sandbox'ın dosyalarında, süreçlerinde, adım çıktılarında ya da proxy logunda açık görünmedi. codetriage'ın proxy'li koşusu durdurulduğu için onda kontrol koşmadı.

**Host'taki veritabanı** (`docker compose up db` gibi, portu Mac'in loopback'inde, `.env`'de `host.docker.internal`): microblog Postgres ve Redis ile 0 konsol adımıyla açıldı (`DB_ON_HOST=1`). `.env` `localhost` derse sandbox'ta çalışmaz (`docs/database.md`); bunu agent'ın bilmesi gerekiyor.

## Düzeltmeler

| Commit | Ne takılıyordu | Ne değişti |
|---|---|---|
| `483b662` | django-on-docker: `.env.dev-sample`'daki `SQL_PASSWORD=hello_django` gizlendi; `hello_django` aynı zamanda Django paketinin adı, dizin adı ve `ROOT_URLCONF` marker oldu, migrate düştü | `discover` `-sample`, `-example`, `-template` ile biten dosyaları da örnek sayıyor (`.env.example` gibi) |
| `086a178` | spring-petclinic: `-sandbox-dockerfile` ile gelen Java'da proxy'nin CA'sı yoktu, Maven PKIX hatasıyla düştü | `keytool` import kullanıcının satırlarından sonra |
| `739bff7` | node-express-boilerplate: lockfile'sız `npm install` 13 dk sürünüp düştü; 20 MB'lık packument'lerde detector'lar binlerce bakımcı e-postası gizliyordu (tek dokümanda 12.313 e-posta, 125 "kart", 144 "parola") | Public registry'nin metin yanıtı detector'lardan geçmiyor |
| `08c648a`, `98de9c4` | Aynı install hâlâ dakikalar sürüyordu: npm'in her yanıtında yeni bir Cloudflare çerezi (`__cf_bm`), rubygems'in her yanıtında başka bir Fastly backend adresi (`X-Backend`) store'a yeni değer olarak giriyordu. Her yeni değer bilinen-değer eşleştiricisini baştan kuruyor ve projeksiyonu baştan tarıyor: profilde CPU'nun %65'i (npm) ve %90'ı (bundler), proxy'ye TCP bağlantısı 1-5 sn | Public registry'nin header'larında yalnızca bilinen değerler maskeleniyor. npm install 75-105 sn (proxy'siz 106-114 sn) |
| `de7bd13` | laravel-realworld: `composer.lock`'taki yazar e-postaları bilinen değer olmuştu; ilk düzeltmedeki tarama bunları packagist yanıtında görünce yanıtı bütünüyle reddediyordu | Registry metninde bilinen değer maskeleniyor, yanıt reddedilmiyor (64 MB'a kadar) |
| `f785491` | node-express-realworld: Prisma motorlarını `binaries.prisma.sh`'den indiriyor; host `allow`'da değildi, `allow` sonrası binary yanıt strict modda reddedildi (502) ve konsol bunun için hiçbir şey söylemedi | Host built-in registry listesinde ve varsayılan policy'de. Proje 0 konsol adımıyla açılıyor |

Harness tarafında: `tools/live/launch` `-sandbox-dockerfile` alıyor, `tools/live/live.py` `up()` onu geçiriyor. `tools/live/launch`'ın `-yes`'i artık `-home-credentials` (launch artık sormuyor), kullanılmayan `Deps.Confirm` silindi.

## Detect için false positive'ler

`internal/detect`'e dokunulmadı; bunlar detect üzerinde çalışan agent için. Hepsi gerçek projelerdeki değerler.

1. **4 parçalı sürüm IPv4 sanılıyor** (kural `ipv4`): codetriage'ın `Gemfile`'ında `gem "rails", "8.1.4.1"` sandbox'ta `198.19.136.180` oluyor, `Gemfile.lock`'ta 77 stand-in. Bundler gem'i bulamıyor; bilinen değer olan sürümler rubygems'in `/versions` dosyasında maskelenince checksum tutmuyor ve bundler bütün indekse düşüyor (her gem için bir istek: saatler). Sürüm URL'de gidince onay da istiyor. Rails'in sürümleri 4 parçalı: **bütün Rails projelerini durdurur.** Kullanıcı stand-in'i `fp` ile kaldıramıyor: agent'ın gördüğünde marker ID yok.
2. **`.env`'de kısa sıradan değerler token sanılıyor** (kural `secret-heavy-env`): `SQL_ENGINE=django.db.backends.postgresql`, `SQL_HOST=db.rplive.internal` (host stand-in değil, token), Laravel'in `CACHE_DRIVER=file`'ı. `file` sonra her yerde eşleşiyor: packagist metadata'sında `phpunit/php-file-iterator` paket adı marker oluyor, composer çözemiyor, cache'i de bozuluyor. **Varsayılan Laravel `.env`'i ile her Laravel projesini durdurur.**
3. **Anahtar adında `auth` geçince değer token** (kural `key-context`): `composer.lock`'ta `"illuminate/auth": "self.version"`, `"JWTAuth": "Tymon\\JWTAuth\\..."`.
4. **Örnek SQL'deki parola her yerde** (kural `sql-identified-by`): spring-petclinic'in `user.sql`'inde `IDENTIFIED BY 'petclinic'`. `petclinic` aynı zamanda artifactId, DB adı ve DB kullanıcısı: kullanıcı adı marker gidiyor, login düşüyor, jar'ın adı marker. `fp` ile geçiyor.
5. **`async` parola sanılıyor** (kural `assignment`): node-express-boilerplate `src/services/auth.service.js`.
6. **Rails migration dosya adları** (`db/migrate/20120222223509_...rb`): `discover` 88 dosya için "agent bu adı olduğu gibi görür" uyarısı basıyor.
7. **Kod, kilit dosyaları ve README'ler:** Laravel'in `app/Http/Kernel.php`'sinde 35, `app/Models/Article.php`'de 5 parola ve token tipinde stand-in; `yarn.lock`'ta 22 parola; node-express-realworld'ün `auth.service.test.ts`'inde 13; README'lerde e-posta ve parola. Uygulamayı bozmadı ama modelin gördüğü kodu bozuyor.

## Açık sorunlar

Hiçbiri bu dalda düzeltilmedi.

1. **Projenin kendi Compose servisleri.** `.env` çoğunlukla `DB_HOST=db` diyor. Policy tek etiketli adı reddediyor (`"db": not a host pattern`), launch açılmıyor. Reddetmese de sandbox kullanıcının Compose ağındaki `db`'ye ulaşamaz. Bugünkü yol: servisi host'ta yayınlamak ve `host.docker.internal` yazmak, ya da tam adlı bir sunucu.
2. **Store'a her yeni değer pahalı.** Registry'ler için kapandı, genel sorun duruyor: yeni bir değer bilinen-değer eşleştiricisini baştan kuruyor (`detect.knownValues`) ve projeksiyonun bütün dosyalarını baştan tarıyor (`fsproj.Sync` → `rescrub`). Her yanıtta yeni çerez ya da adres dönen herhangi bir host proxy'yi CPU'ya bağlar.
3. **Strict modda reddedilen binary yanıt konsolda görünmüyor.** Agent 502 görüyor, kullanıcıya "registries'e ekle" denmiyor. `allow` dışında hiçbir policy listesi (`registries`, `uninspected`) çalışırken değişmiyor: SMTP gibi TLS'siz bir port için policy dosyası ve yeniden launch gerekiyor.
4. **MongoDB yok** (`docs/database.md`): boilerplate login'de düşüyor.
5. **`fp` sonrası projeksiyon dosyaları birkaç saniye içinde yeniden yazıyor.** Hemen tekrar denenen komut eski marker'ı görüyor (spring'de görüldü).
6. **Dizin adındaki değer `fp` edilince projeksiyon dizini bölüyor:** bir kısmı marker adlı dizinde kalıyor (`483b662`'den önce django'da görüldü).
7. **Projeksiyon büyük-küçük harfe duyarlı, Mac'teki workspace değil:** go-gin-example'ın `vendor/github.com/Unknwon` dizini `unknwon` olarak import ediliyor; Mac'te derleniyor, sandbox'ta derlenmiyor. Ölçümde `-mod=mod` kullanıldı.
8. **Bilinen değer içeren build çıktısı** (spring'de `target/spring-<marker>.jar`) yalnızca sandbox'ta kalıyor.

## Projeler

| Proje | Repo | Servisler | Ölçüm için yapılan |
|---|---|---|---|
| django-on-docker | testdrivenio/django-on-docker | Postgres | `.env.dev`'deki boşluklu değer tırnaklı |
| microblog | miguelgrinberg/microblog | Postgres, Redis | yok |
| node-express-boilerplate | hagopj13/node-express-boilerplate | MongoDB | `NODE_ENV` eklendi, `npm install --ignore-scripts` |
| node-express-realworld | gothinkster/node-express-realworld-example-app | Postgres (Prisma) | yok |
| go-gin-example | eddycjy/go-gin-example | MySQL, Redis | `go build -mod=mod` (açık sorun 7), şema MySQL'e init ile |
| spring-petclinic | spring-projects/spring-petclinic | Postgres | Java `maven:3-eclipse-temurin-21`'den |
| laravel-realworld | alexeymezenin/laravel-realworld-example-app | MySQL | kilit PHP 8.0'lık: `composer update -W --no-security-blocking` |
| codetriage | codetriage/CodeTriage | Postgres, Redis | Ruby `ruby:4.0-bookworm`'den |

## Yeniden koşmak

```
# klonlar: SRC/<proje>/repo (projects.py repo adresini veriyor)
git clone --depth 1 https://github.com/testdrivenio/django-on-docker SRC/django-on-docker/repo
python3 tools/live-projects/run.py SRC OUT                      # hepsi, iki mod
python3 tools/live-projects/run.py SRC OUT microblog --mode=proxy
DB_ON_HOST=1 python3 tools/live-projects/run.py SRC OUT microblog --mode=proxy
python3 tools/live-projects/summary.py OUT                      # tablo
```

Docker, Go ve Python 3 gerekiyor; ağ yalnızca klon, Docker Official imajları ve container içindeki paket kurulumları için. Container'lar `rplive-p-*` ve `rp-rplive-*`, koşu sonunda siliniyor; imajlar (`rplive-proxy`, `rplive-p-*-plain`) kalıyor. `KEEP=1` koşuyu ayakta bırakır, `SKIP_PROXY_BUILD=1` proxy imajını yeniden kurmaz.
