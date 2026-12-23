# redact-proxy benchmark'ı: 226 repo

Listedeki 226 reponun **144'ü bugünkü kodla takılır, 68'i açılır**; 14'ü desteklenmeyen bir şey istiyor. Takılan 144 reponun 109'unda proxy, sır olmayan kodu ya da ayarı sır sanıp değiştiriyor. Kalan 35'inin çoğunda marker'ın biçimi uymuyor (`@`'sız e-posta, yanlış uzunlukta anahtar), birkaçında git engeli var. Bunlar dosya karşılaştırmasından çıkan tahminler: hiçbir repo baştan sona kurulmadı.

22 Aralık 2026 · `live-projects` dalı (84031ce) · repolar 18 Aralık'taki commit'lere sabit. İlk 100 reponun sırası `pins.txt`'te, kontrol edilmiş kurulum adımları `setup.json`'da, ilk on proje `PILOT.md`'de.

| Beklenen sonuç | Anlamı | İlk 100 | Kalan 126 | Toplam |
|---|---|---:|---:|---:|
| `should_pass` | proxy görünmez olmalı | 16 | 1 | 17 |
| `proxy_stress` | açılmalı, ama proxy'nin bir mekanizmasından geçiyor (onay, ek host, veritabanına proxy'nin giriş yapması) ya da yalnız testleri bozuluyor | 35 | 16 | 51 |
| `projection_breaks` | bugünkü kodla bir adım takılıyor: kurulum, derleme, başlatma ya da ilk istek (giriş ve kayıt dahil) | 44 | 100 | 144 |
| `negative_control` | tasarım gereği desteklenmiyor | 5 | 9 | 14 |
| toplam | | 100 | 126 | 226 |

"Açılır" daha zayıf bir tahmin. İlk karşılaştırmada 93 repo açılır görünüyordu; paketler indirilince ve adımlar ilk isteğe kadar tek tek izlenince 26'sı düştü. Bugün açılır görünen 68 reponun hepsi böyle izlendi, ama hiçbiri çalıştırılmadı.

## Koşudan önce

- **Bugünü mü ölçeceksin, düzeltilmiş hali mi?** Düzeltmeden koşarsan sonuç bugünkü durumun sayısıdır: ilk 100 reponun 44'ü takılır, çoğu aşağıdaki birkaç nedenin tekrarı. Önce düzeltirsen aynı koşu yeni hataları gösterir. Veri kaybını (aşağıda 1) iki durumda da önce kapat: pilotun "Değiştir" görevi gerçek dosyalara yazıyor.
- **İmaj.** Sandbox'ta Node 24, Python 3.11 ve GCC var; Go, Rust, JDK, .NET, PHP, Ruby ve Elixir yok. İlk 100 reponun 76'sı ek satır istiyor: `setup.json`'da `toolchain`, `launch -sandbox-dockerfile <dosya>` ile verilir.
- **Host'lar.** `-policy-file` varsayılan listenin yerine geçer, ona eklenmez: `deploy/default-policy.json`'ı kopyala, üstüne ekle. İlk 100 reponun 30'u veritabanı dışında ek host istiyor. Hepsini baştan yaz, `uninspected` ve `registries` sandbox açıkken değişmiyor.
- **Başlatma.** `start` adımı dönmez ve sunucu hemen hazır olmaz: sonraki isteği port açılınca at.
- **Canlı koşularınla farkı.** Orada 8 projenin 7'si açıldı, çünkü `fp` ve `approve` elle adım sayılıyordu. Burada `approve` isteyen repo açılır, `fp` isteyen takılır sayılıyor. Adımlara göre ilk 100'de takılan 44 reponun 24'ü yalnız `fp` ile geçiyor; senin ölçünle açılan sayısı 51 değil 75 olur. Ortak dört projede iki liste aynı sonucu veriyor, ama üçünün etiketi zaten o koşuya dayanıyor: bağımsız doğrulama değil.

## Önce düzeltilecek üç hata

1. **Agent'ın düzenlediği dosyadan kod siliniyor.** 8 KiB'tan uzun bir sır sandbox'ta `__redacted_cut__` olarak görünüyor; END satırı olmayan bir `-----BEGIN` başlığından sonraki her şey de böyle bir sır sayılıyor. Agent o satıra dokunursa ya da marker dosyanın sonundayken altına tek satır eklerse, kesilen kısım gerçek dosyadan siliniyor. Uyarı yok, yedek yok. Proxy'nin kendi `merge` fonksiyonuyla denedim: `jpadilla/pyjwt` `tests/test_algorithms.py` 1939 satırdan 117'ye indi. Listedeki 19 repoda böyle 48 dosya var. Yer: `internal/fsproj/fsproj.go`, `merge`.
2. **Varsayılan policy'yle Go, PHP ve Elixir paketleri inmiyor.** Go: `storage.googleapis.com` eksik. Ölçülen 28 Go reposunun 17'si ilk adımda duruyor; host eklenince 14'ü iniyor, crush, sops ve gitea başka bir nedenle (N25) yine duruyor. Composer: `api.github.com` ve `codeload.github.com` (12 repo). Elixir: `hex.pm`, `repo.hex.pm`, `github.com` (6 repo), imajda da `HEX_CACERTS_PATH`. Zip inen host `registries`'e de yazılmalı.
3. **Büyük repolarda proxy açılmadan süresi doluyor.** Launcher konteynerleri 600 saniye bekliyor (`internal/launch/launch.go:349`), ilk projeksiyonun bu sürede bitmesi gerek. 2,1 GHz'lik bir Xeon'da ölçülen işlemci süresi: gitea 1394-2216 saniye, Stirling-PDF 1520-1625, LibreChat 1442, chatwoot 695; authelia 3697, monica 4278 saniyeden sonra hâlâ bitmemişti, orada kestim. Hızlı bir Mac'te süre kısalır. Neden: öğrenilen her değer, bilinen bütün değerlerin eşleştiricisini baştan kurduruyor (`internal/detect/known.go:66`). Denediğim yama aynı çıktıyı gitea'da 56, chatwoot'ta 81, Kavita'da 326 yerine 41 saniyede veriyor; monica ve n8n yamayla da sınıra yakın kalıyor.

## Hangi düzeltme kaç repoyu açar

En kısa yol tek bir kural: kaynak dosyada yalnız string ve yorum içini maskelemek. Tırnağın dışındaki `time.Local` ya da `String?` sır olamaz. Shell, Dockerfile ve YAML'de tırnaksız parola olabildiği için kural onlara uygulanmamalı. Bu kural tek başına en çok 35 repoyu açar (5'inde kanıtlanmamış bir engel daha var), ilk üç değişiklik 61, ilk beş 81 repoyu. Kaç gerçek sırrı kaçıracağını ölçmedim. Tablo bu sırada.

| Değişiklik | Bugün ne oluyor | Durdurduğu repo | Tek engeli bu olan | Buraya kadar açılan |
|---|---|---:|---:|---:|
| Kaynak dosyada yalnız string ve yorum içini maskele | Tırnak dışındaki kod sır ya da iç host sanılıyor: `time.Local`, `Rails.env.local?`, `password: String?` | 76 | 35 | 35 |
| E-postanın yerine geçerli biçimde bir e-posta koy | Marker'da `@` yok: composer, setuptools ve hatchling yazar e-postasını, uygulamalar ayar ve örnek verideki adresi reddediyor | 28 | 10 | 50 |
| Env'deki sıradan ayarı sır sayma | Adı `AUTH` ya da `TOKEN` içeren veya 16 karakteri geçen değer sır oluyor: URL, `host:port`, dosya yolu, süre, sıradan kelime; aynı değer kodda da değişiyor | 18 | 7 | 61 |
| Anahtarın yerine aynı uzunlukta ve alfabede bir değer koy | Uygulama 32 karakter, 64 hex ya da Base64 istiyor; 52-54 karakterlik marker geçmiyor | 18 | 6 | 72 |
| Anahtar başlığından sonra yalnız Base64 satırlarını anahtar say | END satırı olmayan `-----BEGIN` başlığı dosyanın kalanını tek anahtar yapıyor, o kodun 16 baytlık parçaları bütün repoda değişiyor: gitea'da 505, LibreChat'te 2241 dosya artık ayrıştırılamıyor | 15 | 2 | 81 |
| Workspace içinden de paket aracının git komutlarına izin ver | Bundler ve pip git'ten paket klonluyor, sandbox'taki git reddediyor | 9 | 4 | 86 |
| Sandbox'ta araçların okuyabileceği bir `.git` bulundur | husky 7, Grgit ve git-cliff `.git` klasörünü kendileri okuyor; sandbox'ta klasör yok, kurulum ya da araç duruyor | 9 | 3 | 91 |
| Manifest ve kilit dosyasında bağımlılık adına ve sürümüne dokunma | `1.1.1.2` IP, `next-auth: 5.0.0-beta.25` token, `^1.0.0` parola sanılıyor; paket bulunamıyor | 14 | 2 | 95 |
| `gradle-wrapper.jar`'ı sandbox'a geçir | Zip olduğu için gönderilmiyor, `./gradlew` hiç başlamıyor. Gradle her sürümün özetini yayımlıyor, özeti tanınan jar geçebilir | 8 | 2 | 103 |
| Kuralın değerin dışına taşmasını önle | Kapanış tırnağı, `}` ya da kaçış karakteri de değere katılıyor; dosya artık ayrıştırılamıyor | 8 | 2 | 109 |
| Boş env satırlarını birleştirme | Arka arkaya boş `KEY=` satırları tek değer sanılıyor, değişken adları siliniyor | 5 | 2 | 114 |
| Sırrın 16 baytlık parçasını tek başına sır sayma | Bir sırrın 16 baytı, `https://github.com/` gibi ortak bir metinle aynıysa o metin her yerde değişiyor | 6 | 1 | 118 |
| Parola özetinin yerine geçerli bir özet koy | Örnek verideki bcrypt özeti marker'a dönüyor, kurulumla gelen kullanıcı giremiyor | 6 | 1 | 122 |
| Kodda `password` anahtarının yanındaki sıradan kelimeyi parola sayma | Laravel'in varsayılan `User` modelindeki `'password' => 'hashed'` satırında `hashed` marker'a dönüyor, kullanıcı oluşturan her istek `InvalidCastException` veriyor | 5 | 2 | 125 |
| Yer tutucuyu parola sayma | `{dbpass}` ya da `$VAR` parolanın kendisi sanılıyor | 3 | 2 | 128 |
| Halka açık paket deposunun cevabını olduğu gibi geçir | Repodaki örnek parola ya da e-posta indirilen bir PyPI paketinde ya da Go modülünde de geçiyorsa gateway cevabı değiştiriyor ya da kesiyor; pip hash'i tutmuyor diye, Go yarıda kalıyor diye duruyor | 3 | 1 | 131 |
| IP aralığının yerine geçerli bir aralık koy | `169.254.0.0/16` eğik çizgisiz marker'a, `100.64.0.0/10` geçersiz bir aralığa dönüyor; ağ listesini okuyan kod hata veriyor | 3 | – | 133 |
| Git'in yok saydığı ayar dosyalarını da sandbox'a gönder; göndermiyorsan açılışta söyle | `settings.toml`, `configuration.py` gibi dosyalar sandbox'a hiç gitmiyor, uygulama ayarsız kalıyor | 3 | – | 136 |
| Belgeden ve düz metinden öğrenilen kelimeyi koda uygulama | README ya da yorumdaki cümleden parola öğreniliyor (`option`, `config,`), aynı kelime her yerde değişiyor | 3 | – | 138 |
| İlk projeksiyonu hızlandır | Öğrenilen her yeni değer bilinen bütün değerlerin eşleştiricisini baştan kurduruyor; büyük repoda ilk projeksiyon launcher'ın 600 saniyelik sınırına sığmıyor, sandbox açılmıyor | 2 | – | 140 |
| JDK 8'de sertifikayı `-cacerts` yerine `-keystore` ile ekle | Sandbox imajı kurulurken çalışan `keytool -cacerts` JDK 9'la geldi; JDK 8'li imaj hiç kurulmuyor | 1 | – | 141 |
| Node'a sertifikayı `NODE_OPTIONS=--use-system-ca` ile de ver | Turborepo görevlere `NODE_EXTRA_CA_CERTS`'i geçirmiyor, Node'un HTTPS istekleri sertifika hatasıyla düşüyor | 1 | 1 | 142 |
| Diğer | Tek repoyu etkileyen nedenler | 2 | 1 | 144 |

## Koşu sırası

`pins.txt` üç dalga: 1, `docs/benchmark-pilot.md`'nin istediği 10 proje (★); 2, ilk 100 reponun kalanı; 3, sonrası (126 repo).

İlk 100 repoda aynı nedenden takılan en çok 9 repo var; fazlası yeni bilgi vermez, boşuna süre harcar. İlk 100 reponun 44'ünün takılmasını bekliyorum (5 `negative_control` ayrıca açılmaz), bütün listenin ise yarısından fazlasının.

| Yer | Repo | DB | Beklenen | Not |
|---|---|---|---|---|
| Node/TS | [trpc/examples-next-prisma-starter](https://github.com/trpc/examples-next-prisma-starter) | Postgres | `proxy_stress` | Şema ve örnek veri için iki komut daha var |
| Node/TS | [TonyMckes/conduit-realworld-example-app](https://github.com/TonyMckes/conduit-realworld-example-app) | Postgres | `proxy_stress` | Express ve React. Host ve parola ayrı satırlarda, bu yüzden bir `approve` bekler |
| Python | [wagtail/bakerydemo](https://github.com/wagtail/bakerydemo) | Postgres | `projection_breaks` | **Girişte takılması beklenen örnek.** Django ve Wagtail. Sayfalar açılır, ama README'deki `admin / changeme` girişi reddedilir: örnek verideki parola özetleri marker'a dönüyor |
| Python | [mdn/django-locallibrary-tutorial](https://github.com/mdn/django-locallibrary-tutorial) | Postgres | `should_pass` | MDN'in Django eğitimi. DB adresi tek satır (`DATABASE_URL`); verilmezse SQLite'a düşer, o yüzden Postgres'i açıkça ver |
| Java/Spring | [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) | Postgres | `proxy_stress` | `postgres` profili. Parola ayrı satırda, bir `approve` bekler |
| .NET | [neozhu/CleanArchitectureWithBlazorServer](https://github.com/neozhu/CleanArchitectureWithBlazorServer) | Postgres | `projection_breaks` | **Takılması beklenen örnek.** `TimeZoneInfo.Local` iç host sanılıyor, derleme durur |
| Go | [amitshekhariitbhu/go-backend-clean-architecture](https://github.com/amitshekhariitbhu/go-backend-clean-architecture) | MongoDB | `projection_breaks` | **Takılması beklenen örnek.** Modüller için `storage.googleapis.com` gerekir, sonra `time.Local` yüzünden derleme durur. MongoDB burada parolasız; desteklenmeyen parolalı login'i göstermez |
| PHP | [pinkary-project/pinkary.com](https://github.com/pinkary-project/pinkary.com) | MySQL | `projection_breaks` | **Kayıtta takılması beklenen örnek.** Laravel, gerçek bir site. Ana sayfa açılır, kayıt 500 verir: `'password' => 'hashed'` satırındaki `hashed` parola sanılıyor. Composer için iki GitHub host'u gerekir |
| Ruby | [jeremyevans/roda-sequel-stack](https://github.com/jeremyevans/roda-sequel-stack) | Postgres | `proxy_stress` | Sırlar ortam değişkeninden geliyor; eski bir `.env.rb` kalırsa proxy'de bozulur |
| Rust | [ndelvalle/rustapi](https://github.com/ndelvalle/rustapi) | Postgres | `proxy_stress` | Axum. DB adresi `config/*.json` ya da ortam değişkeninden geliyor |

Altısının açılmasını, dördünün takılmasını bekliyorum. Pilot böylece bu listenin tahminini de sınar: on tahminden çoğu tutmazsa etiketlere güvenme.

## Policy'ye eklenecek host'lar

Repoların istediği, varsayılan policy'de olmayan bütün host'lar. Zip ya da binary inen host `registries`'e de yazılmalı, yoksa cevap reddediliyor. Veritabanının host'u burada yok: `allow`'a portuyla (`db.rplive.internal:5432`), `uninspected`'a portsuz yazılır.

| Host | Repo | İlk 100'de | `registries` de gerekir |
|---|---:|---:|---|
| `github.com` | 25 | 6 | evet |
| `storage.googleapis.com` | 20 | 9 | evet |
| `api.github.com` | 14 | 8 | evet |
| `codeload.github.com` | 13 | 7 | evet |
| `release-assets.githubusercontent.com` | 12 | 4 | evet |
| `hex.pm` | 6 | 1 | – |
| `repo.hex.pm` | 6 | 1 | – |
| `nodejs.org` | 5 | 3 | evet |
| `api.openai.com` | 4 | 1 | – |
| `raw.githubusercontent.com` | 4 | – | evet |
| `api.telegram.org` | 2 | – | – |
| `openaipublic.blob.core.windows.net` | 2 | – | evet |

Tek repo isteyenler (`*`: `registries` de gerekir): `api.cdnjs.com` (eShopOnWeb), `api.pwnedpasswords.com` (laravel.io), `api.realworld.show` (realworld), `api.stripe.com` (checkout-one-time-payments), `archive.ics.uci.edu`* (LLMs-from-scratch), `build.shibboleth.net`* (Stirling-PDF), `cdn.jsdelivr.net`* (demo), `cdn.npmmirror.com`* (bulletproof-react), `cdn.sheetjs.com`* (LibreChat), `cdnjs.cloudflare.com` (eShopOnWeb), `conda.anaconda.org` (handson-ml3), `discord.com` (Python-Discord-Bot-Template), `download-r2.pytorch.org`* (paperless-ngx), `download.db-ip.com`* (analytics), `download.eclipse.org`* (google-java-format), `download.pytorch.org`* (paperless-ngx), `f001.backblazeb2.com`* (LLMs-from-scratch), `fonts.bunny.net`* (laravel), `fonts.googleapis.com` (tailwind-nextjs-starter-blog), `fonts.gstatic.com`* (tailwind-nextjs-starter-blog), `gateway.discord.gg` (Python-Discord-Bot-Template), `jcenter.bintray.com`* (java-jwt), `jitpack.io`* (Lavalink), `m2.dv8tion.net`* (Lavalink), `maven.lavalink.dev`* (Lavalink), `maven.stirlingpdf.com`* (Stirling-PDF), `mirrors.aliyun.com`* (fastapi_best_architecture), `ms-feed-25.pkgs.visualstudio.com`* (graphrag), `packagefeedproxy.microsoft.io`* (graphrag), `pypi.python.org` (alltheplaces), `registry.npmjs.com`* (quickstart), `registry.npmmirror.com`* (bulletproof-react), `repository.jboss.org`* (Stirling-PDF), `sandbox.plaid.com` (quickstart), `slack.com` (bolt-python-starter-template), `wss-primary.slack.com` (bolt-python-starter-template).

## Repolar

- `Dalga`: koşu sırası. `Zorluk`: projeyi proxy olmadan kurmanın zorluğu.
- `Paket indirme` yalnız bağımlılıkların inip inmediğini gösterir; kurulumun kendisi yine de durabilir. `+host`: policy'ye host eklemek gerekiyor. `1 onay`: ilk istek reddediliyor, konsolda bir `approve` sonrası iniyor. `yavaş`: dakikalarca sürüyor, bazısı bitmedi. `geçti (npm)`: yalnız npm denendi. `tek paket`: yalnız bir bağımlılık denendi. `çözüldü`: Composer yalnız sürümleri çözdü (`--dry-run`), paket indirmedi. `okundu`: çalıştırılmadı, paket aracının kodu okundu. `–`: ölçülmedi.
- Son sütun, takılan repoda ilk iki neden; `+2` iki neden daha var demek. Açılan repoda proxy'nin hangi mekanizmasından geçtiği: `biçimli anahtar`, uygulama anahtarın biçimini denetleyebilir; `dış API`, sır dışarıdaki bir servise gidiyor; `olası kırılma`, bozulan bir satır var ama kurulumu durdurduğu kanıtlanmadı.

| # | Dalga | Repo | Eko | Tür | Servis | Zorluk | Sonuç | Paket indirme | Takıldığı yer / zorladığı mekanizma |
|---:|---:|---|---|---|---|---|---|---|---|
| 1 | 1 | [TonyMckes/conduit-realworld-example-app](https://github.com/TonyMckes/conduit-realworld-example-app) ★ | node | fullstack | postgres | kolay | proxy_stress | geçti | DB login: postgres, biçimli anahtar |
| 2 | 1 | [trpc/examples-next-prisma-starter](https://github.com/trpc/examples-next-prisma-starter) ★ | node | fullstack | postgres | orta | proxy_stress | geçti | DB login: postgres |
| 3 | 1 | [mdn/django-locallibrary-tutorial](https://github.com/mdn/django-locallibrary-tutorial) ★ | python | örnek | postgres | kolay | should_pass | geçti | biçimli anahtar |
| 4 | 1 | [wagtail/bakerydemo](https://github.com/wagtail/bakerydemo) ★ | python | örnek | postgres | kolay | projection_breaks | geçti | başlatma: örnek verideki parola özeti marker (`bakerydemo/base/fixtures/bakerydemo.json`) |
| 5 | 1 | [neozhu/CleanArchitectureWithBlazorServer](https://github.com/neozhu/CleanArchitectureWithBlazorServer) ★ | dotnet | web | postgres | orta | projection_breaks | – | derleme: kod iç host adı sanılıyor (`src/Application/Common/Interfaces/IValidationService.cs`) |
| 6 | 1 | [amitshekhariitbhu/go-backend-clean-architecture](https://github.com/amitshekhariitbhu/go-backend-clean-architecture) ★ | go | API | mongodb | orta | projection_breaks | geçti +host | derleme: kod iç host adı sanılıyor (`mongo/mongo.go`) |
| 7 | 1 | [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) ★ | jvm | API | postgres | orta | proxy_stress | geçti | DB login: postgres |
| 8 | 1 | [jeremyevans/roda-sequel-stack](https://github.com/jeremyevans/roda-sequel-stack) ★ | ruby | örnek | postgres | orta | proxy_stress | – | DB login: postgres, olası kırılma, biçimli anahtar |
| 9 | 1 | [ndelvalle/rustapi](https://github.com/ndelvalle/rustapi) ★ | rust | API | postgres | orta | proxy_stress | geçti | DB login: postgres, testler bozuluyor, biçimli anahtar |
| 10 | 1 | [pinkary-project/pinkary.com](https://github.com/pinkary-project/pinkary.com) ★ | php | web | mysql | orta | projection_breaks | çözüldü +host | başlatma: sıradan kelime parola sanılıyor (`app/Models/User.php`) |
| 11 | 2 | [nestjs/typescript-starter](https://github.com/nestjs/typescript-starter) | node | örnek | – | kolay | should_pass | geçti | – |
| 12 | 2 | [saicaca/fuwari](https://github.com/saicaca/fuwari) | node | web | – | kolay | should_pass | geçti | – |
| 13 | 2 | [typicode/json-server](https://github.com/typicode/json-server) | node | CLI | – | kolay | should_pass | geçti | – |
| 14 | 2 | [w3cj/hono-open-api-starter](https://github.com/w3cj/hono-open-api-starter) | node | API | sqlite | kolay | should_pass | geçti | – |
| 15 | 2 | [bee-queue/bee-queue](https://github.com/bee-queue/bee-queue) | node | kütüphane | redis | kolay | proxy_stress | geçti | DB login: redis, testler bozuluyor |
| 16 | 2 | [bezkoder/nodejs-express-sequelize-mysql](https://github.com/bezkoder/nodejs-express-sequelize-mysql) | node | örnek | mysql | kolay | proxy_stress | geçti | DB login: mysql |
| 17 | 2 | [motdotla/dotenv](https://github.com/motdotla/dotenv) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 18 | 2 | [RobinBlomberg/kysely-codegen](https://github.com/RobinBlomberg/kysely-codegen) | node | CLI | postgres | kolay | proxy_stress | geçti | DB login: postgres, ek host: 2 |
| 19 | 2 | [stripe-samples/checkout-one-time-payments](https://github.com/stripe-samples/checkout-one-time-payments) | node | örnek | – | kolay | proxy_stress | geçti | ek host: 1, dış API |
| 20 | 2 | [validatorjs/validator.js](https://github.com/validatorjs/validator.js) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 21 | 2 | [sadmann7/tablecn](https://github.com/sadmann7/tablecn) | node | fullstack | postgres | orta | proxy_stress | geçti | DB login: postgres |
| 22 | 2 | [vercel/ai-chatbot](https://github.com/vercel/ai-chatbot) | node | fullstack | postgres | orta | proxy_stress | 1 onay | DB login: postgres, redis, biçimli anahtar, dış API |
| 23 | 2 | [adocasts/adocasts](https://github.com/adocasts/adocasts) | node | web | postgres, redis | zor | proxy_stress | geçti | DB login: postgres, redis, ek host: 1, testler bozuluyor, biçimli anahtar |
| 24 | 2 | [node-saml/node-saml](https://github.com/node-saml/node-saml) | node | kütüphane | – | kolay | projection_breaks | geçti | kurulum: anahtar başlığından sonraki kod gizleniyor (`src/xml.ts`) |
| 25 | 2 | [atinux/atidone](https://github.com/atinux/atidone) | node | fullstack | sqlite | orta | projection_breaks | takıldı | kurulum: paket adı ya da sürümü sır sanılıyor (`pnpm-lock.yaml`) |
| 26 | 2 | [fastify/demo](https://github.com/fastify/demo) | node | API | mysql | orta | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`src/schemas/auth.ts`) |
| 27 | 2 | [miroslavpejic85/mirotalk](https://github.com/miroslavpejic85/mirotalk) | node | ürün | – | orta | projection_breaks | geçti | başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 28 | 2 | [epicweb-dev/epic-stack](https://github.com/epicweb-dev/epic-stack) | node | fullstack | sqlite | zor | projection_breaks | geçti | derleme: sıradan ayar sır sanılıyor (`.env`) |
| 29 | 2 | [ixartz/Next-js-Boilerplate](https://github.com/ixartz/Next-js-Boilerplate) | node | fullstack | postgres | zor | projection_breaks | proxy'siz de geçmiyor | başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 30 | 2 | [NarHakobyan/awesome-nest-boilerplate](https://github.com/NarHakobyan/awesome-nest-boilerplate) | node | API | postgres | zor | projection_breaks | geçti | başlatma: marker anahtarın biçimine uymuyor (`.env`) |
| 31 | 2 | [hagopj13/node-express-boilerplate](https://github.com/hagopj13/node-express-boilerplate) | node | API | mongodb | kolay | negative_control | geçti | Parolalı MongoDB login'i desteklenmiyor (senin canlı koşunda da burada durdu); parolasız açılmalı |
| 32 | 2 | [semantic-release/semantic-release](https://github.com/semantic-release/semantic-release) | node | CLI | docker | orta | negative_control | takıldı | Testler Docker istiyor; `npm ci` daha önce de takılıyor, temiz bir kontrol değil |
| 33 | 2 | [testjavascript/nodejs-integration-tests-best-practices](https://github.com/testjavascript/nodejs-integration-tests-best-practices) | node | örnek | postgres | orta | negative_control | geçti | Testler docker-compose çağırıyor, DB adresi `localhost:54310` olarak koda gömülü |
| 34 | 2 | [miguelgrinberg/microblog](https://github.com/miguelgrinberg/microblog) | python | web | postgres, redis | kolay | should_pass | geçti | DB login: postgres, biçimli anahtar |
| 35 | 2 | [rednafi/fastapi-nano](https://github.com/rednafi/fastapi-nano) | python | API | – | kolay | should_pass | geçti | biçimli anahtar |
| 36 | 2 | [simonw/sqlite-utils](https://github.com/simonw/sqlite-utils) | python | CLI | sqlite | kolay | should_pass | geçti | – |
| 37 | 2 | [spookylukey/django-htmx-patterns](https://github.com/spookylukey/django-htmx-patterns) | python | örnek | sqlite | kolay | should_pass | geçti | biçimli anahtar |
| 38 | 2 | [streamlit/llm-examples](https://github.com/streamlit/llm-examples) | python | örnek | – | kolay | should_pass | geçti | – |
| 39 | 2 | [arthurdejong/python-stdnum](https://github.com/arthurdejong/python-stdnum) | python | kütüphane | – | kolay | proxy_stress | – | testler bozuluyor |
| 40 | 2 | [simonw/llm](https://github.com/simonw/llm) | python | CLI | sqlite | kolay | proxy_stress | geçti | ek host: 1, dış API |
| 41 | 2 | [slack-samples/bolt-python-starter-template](https://github.com/slack-samples/bolt-python-starter-template) | python | örnek | – | kolay | proxy_stress | geçti | ek host: 2, dış API |
| 42 | 2 | [teamhide/fastapi-boilerplate](https://github.com/teamhide/fastapi-boilerplate) | python | API | mysql, redis | orta | proxy_stress | geçti | DB login: mysql, testler bozuluyor, biçimli anahtar |
| 43 | 2 | [tortoise/tortoise-orm](https://github.com/tortoise/tortoise-orm) | python | kütüphane | postgres | orta | proxy_stress | geçti | DB login: postgres, testler bozuluyor |
| 44 | 2 | [AutomationPanda/bulldoggy-reminders-app](https://github.com/AutomationPanda/bulldoggy-reminders-app) | python | web | – | kolay | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`static/js/htmx.min.js`) |
| 45 | 2 | [dbt-labs/jaffle_shop_duckdb](https://github.com/dbt-labs/jaffle_shop_duckdb) | python | örnek | – | kolay | projection_breaks | geçti | başlatma: reddedilen git komutu (`README.md`) |
| 46 | 2 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | python | ürün | sqlite | kolay | projection_breaks | takıldı | kurulum: paket deposunun cevabı değişiyor (`hc/accounts/tests/test_set_password.py`) |
| 47 | 2 | [JacobCoffee/niapi](https://github.com/JacobCoffee/niapi) | python | API | – | kolay | projection_breaks | okundu | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`) |
| 48 | 2 | [ultrajson/ultrajson](https://github.com/ultrajson/ultrajson) | python | kütüphane | – | kolay | projection_breaks | geçti | kurulum: `.git` klasörü yok (`setup.py`) |
| 49 | 2 | [Azure-Samples/msdocs-flask-postgresql-sample-app](https://github.com/Azure-Samples/msdocs-flask-postgresql-sample-app) | python | örnek | postgres | orta | projection_breaks | geçti | başlatma: URL'deki yer tutucu parola sanılıyor (`azureproject/development.py`) |
| 50 | 2 | [DjangoGirls/djangogirls](https://github.com/DjangoGirls/djangogirls) | python | web | postgres | orta | projection_breaks | geçti | başlatma: URL'deki yer tutucu parola sanılıyor (`djangogirls/settings.py`) |
| 51 | 2 | [HackSoftware/Django-Styleguide-Example](https://github.com/HackSoftware/Django-Styleguide-Example) | python | API | postgres | orta | projection_breaks | geçti | başlatma: kod iç host adı sanılıyor (`config/settings/email_sending.py`) |
| 52 | 2 | [outreachy/website](https://github.com/outreachy/website) | python | web | sqlite | orta | projection_breaks | geçti (npm) | kurulum: reddedilen git komutu (`Pipfile`) |
| 53 | 2 | [pgjones/tozo](https://github.com/pgjones/tozo) | python | fullstack | postgres | orta | projection_breaks | okundu | başlatma: sıradan ayar sır sanılıyor (`backend/development.env`) |
| 54 | 2 | [kkrypt0nn/Python-Discord-Bot-Template](https://github.com/kkrypt0nn/Python-Discord-Bot-Template) | python | örnek | sqlite | kolay | negative_control | geçti | Discord token'ı WebSocket mesajının içinde istiyor, proxy orada değer geri koymuyor |
| 55 | 2 | [mongodb-developer/mongodb-with-fastapi](https://github.com/mongodb-developer/mongodb-with-fastapi) | python | örnek | mongodb | kolay | negative_control | geçti | Parolalı MongoDB login'i desteklenmiyor, uygulama açılır ama veri okuyamaz |
| 56 | 2 | [lz4/lz4](https://github.com/lz4/lz4) | c_cpp | kütüphane | – | kolay | should_pass | – | – |
| 57 | 2 | [curl/trurl](https://github.com/curl/trurl) | c_cpp | CLI | – | kolay | proxy_stress | – | testler bozuluyor |
| 58 | 2 | [ninja-build/ninja](https://github.com/ninja-build/ninja) | c_cpp | CLI | – | kolay | proxy_stress | – | testler bozuluyor |
| 59 | 2 | [pgbouncer/pgbouncer](https://github.com/pgbouncer/pgbouncer) | c_cpp | API | postgres | orta | projection_breaks | geçti (pip) | derleme: kod parola/token sanılıyor (`src/client.c`) |
| 60 | 2 | [ardalis/CleanArchitecture](https://github.com/ardalis/CleanArchitecture) | dotnet | örnek | sqlite | kolay | should_pass | – | – |
| 61 | 2 | [gothinkster/aspnetcore-realworld-example-app](https://github.com/gothinkster/aspnetcore-realworld-example-app) | dotnet | API | sqlite | kolay | should_pass | – | biçimli anahtar |
| 62 | 2 | [davidfowl/TodoApi](https://github.com/davidfowl/TodoApi) | dotnet | API | sqlite | kolay | proxy_stress | – | testler bozuluyor |
| 63 | 2 | [NimblePros/eShopOnWeb](https://github.com/NimblePros/eShopOnWeb) | dotnet | web | – | orta | projection_breaks | – | başlatma: marker parola kuralına uymuyor (`src/ApplicationCore/AuthorizationConstants.cs`) |
| 64 | 2 | [mirego/elixir-boilerplate](https://github.com/mirego/elixir-boilerplate) | elixir | örnek | postgres | orta | projection_breaks | geçti (npm) +host | başlatma: marker anahtarın biçimine uymuyor (`.env.dev`) |
| 65 | 2 | [joho/godotenv](https://github.com/joho/godotenv) | go | kütüphane | – | kolay | should_pass | geçti | – |
| 66 | 2 | [danielgtaylor/huma](https://github.com/danielgtaylor/huma) | go | kütüphane | – | kolay | proxy_stress | geçti +host | ek host: 1, testler bozuluyor |
| 67 | 2 | [git-bug/git-bug](https://github.com/git-bug/git-bug) | go | CLI | – | kolay | proxy_stress | geçti +host | ek host: 1, testler bozuluyor |
| 68 | 2 | [gothinkster/golang-gin-realworld-example-app](https://github.com/gothinkster/golang-gin-realworld-example-app) | go | API | sqlite | kolay | proxy_stress | geçti | testler bozuluyor |
| 69 | 2 | [mikestefanello/pagoda](https://github.com/mikestefanello/pagoda) | go | web | sqlite | kolay | proxy_stress | geçti | testler bozuluyor, biçimli anahtar |
| 70 | 2 | [amacneil/dbmate](https://github.com/amacneil/dbmate) | go | CLI | mysql, postgres | orta | proxy_stress | geçti +host | DB login: mysql, postgres, ek host: 1, testler bozuluyor |
| 71 | 2 | [riverqueue/riverui](https://github.com/riverqueue/riverui) | go | web | postgres | orta | proxy_stress | geçti +host | DB login: postgres, ek host: 1 |
| 72 | 2 | [golang-jwt/jwt](https://github.com/golang-jwt/jwt) | go | kütüphane | – | kolay | projection_breaks | geçti | başlatma: bir sırrın parçası kodda da geçiyor (`test/sample_key.pub`) |
| 73 | 2 | [sqlc-dev/sqlc](https://github.com/sqlc-dev/sqlc) | go | CLI | mysql, postgres | kolay | projection_breaks | geçti +host | başlatma: sıradan ayar sır sanılıyor (`.env`); başlatma: bir sırrın parçası kodda da geçiyor (`.env`) |
| 74 | 2 | [dhax/go-base](https://github.com/dhax/go-base) | go | API | postgres | orta | projection_breaks | geçti | başlatma: boş env satırları siliniyor (`.env`) |
| 75 | 2 | [Massad/gin-boilerplate](https://github.com/Massad/gin-boilerplate) | go | API | postgres, redis | orta | projection_breaks | geçti +host | başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 76 | 2 | [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | jvm | web | postgres | kolay | should_pass | geçti | – |
| 77 | 2 | [google/google-java-format](https://github.com/google/google-java-format) | jvm | CLI | – | kolay | proxy_stress | geçti | ek host: 1, testler bozuluyor |
| 78 | 2 | [alexey-lapin/realworld-backend-micronaut](https://github.com/alexey-lapin/realworld-backend-micronaut) | jvm | API | h2 | kolay | projection_breaks | – | derleme: `gradle-wrapper.jar` yok (`gradle/wrapper/gradle-wrapper.jar`); başlatma: marker anahtarın biçimine uymuyor (`service/src/main/resources/application.yml`) |
| 79 | 2 | [gothinkster/spring-boot-realworld-example-app](https://github.com/gothinkster/spring-boot-realworld-example-app) | jvm | API | sqlite | kolay | projection_breaks | takıldı (tek paket) | kurulum: sürüm numarası IP sanılıyor (`build.gradle`); kurulum: paket adı ya da sürümü sır sanılıyor (`build.gradle`); +2 |
| 80 | 2 | [spring-guides/tut-spring-boot-kotlin](https://github.com/spring-guides/tut-spring-boot-kotlin) | jvm | örnek | h2 | kolay | projection_breaks | geçti | derleme: `gradle-wrapper.jar` yok (`gradle/wrapper/gradle-wrapper.jar`) |
| 81 | 2 | [melloware/quarkus-monorepo](https://github.com/melloware/quarkus-monorepo) | jvm | fullstack | postgres | orta | projection_breaks | geçti | derleme: e-posta yerine geçersiz marker (`src/main/webui/openapi.yaml`) |
| 82 | 2 | [elunez/eladmin](https://github.com/elunez/eladmin) | jvm | fullstack | mysql, redis | zor | projection_breaks | 1 onay | kurulum: imaj kurulamıyor (`eladmin/pom.xml`); derleme: kod parola/token sanılıyor (`eladmin/eladmin-system/src/main/java/vip/eladmin/system/service/impl/AuthorizationServiceImpl.java`) |
| 83 | 2 | [jhipster/jhipster-sample-app](https://github.com/jhipster/jhipster-sample-app) | jvm | fullstack | postgres | zor | projection_breaks | geçti | başlatma: örnek verideki parola özeti marker (`src/main/resources/config/liquibase/data/user.csv`); başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 84 | 2 | [filamentphp/demo](https://github.com/filamentphp/demo) | php | örnek | sqlite | kolay | projection_breaks | çözüldü +host | başlatma: e-posta yerine geçersiz marker (`app/Filament/Pages/Auth/Login.php`) |
| 85 | 2 | [laravel/laravel](https://github.com/laravel/laravel) | php | örnek | sqlite | kolay | projection_breaks | çözüldü +host | başlatma: sıradan kelime parola sanılıyor (`app/Models/User.php`) |
| 86 | 2 | [slimphp/Slim-Skeleton](https://github.com/slimphp/Slim-Skeleton) | php | örnek | – | kolay | projection_breaks | takıldı +host | kurulum: yazar e-postası yerine geçersiz marker (`composer.json`) |
| 87 | 2 | [symfony/demo](https://github.com/symfony/demo) | php | örnek | sqlite | kolay | projection_breaks | çözüldü +host | kurulum: sıradan ayar sır sanılıyor (`config/packages/doctrine.yaml`); başlatma: e-posta yerine geçersiz marker (`src/DataFixtures/AppFixtures.php`) |
| 88 | 2 | [laravelio/laravel.io](https://github.com/laravelio/laravel.io) | php | web | mysql | orta | projection_breaks | çözüldü +host | başlatma: sıradan ayar sır sanılıyor (`database/schema/mysql-schema.sql`) |
| 89 | 2 | [sqlpage/SQLPage](https://github.com/sqlpage/SQLPage) | polyglot | web | postgres | orta | proxy_stress | geçti (cargo, npm) | testler bozuluyor |
| 90 | 2 | [github/choosealicense.com](https://github.com/github/choosealicense.com) | ruby | web | – | kolay | projection_breaks | geçti | kurulum: reddedilen git komutu (`Gemfile.lock`) |
| 91 | 2 | [rubygems/gemstash](https://github.com/rubygems/gemstash) | ruby | API | sqlite | kolay | projection_breaks | – | başlatma: kod parola/token sanılıyor (`lib/gemstash/db/authorization.rb`) |
| 92 | 2 | [rubyforgood/human-essentials](https://github.com/rubyforgood/human-essentials) | ruby | web | postgres | orta | projection_breaks | yavaş | kurulum: e-posta yerine geçersiz marker (`db/seeds.rb`) |
| 93 | 2 | [tokio-rs/mini-redis](https://github.com/tokio-rs/mini-redis) | rust | örnek | – | kolay | should_pass | geçti | – |
| 94 | 2 | [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | rust | CLI | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 95 | 2 | [sharkdp/bat](https://github.com/sharkdp/bat) | rust | CLI | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 96 | 2 | [orhun/git-cliff](https://github.com/orhun/git-cliff) | rust | CLI | – | kolay | projection_breaks | geçti | başlatma: `.git` klasörü yok (`git-cliff-core/src/repo.rs`) |
| 97 | 2 | [gothinkster/node-express-realworld-example-app](https://github.com/gothinkster/node-express-realworld-example-app) | node | API | postgres | orta | proxy_stress | geçti | DB login: postgres, biçimli anahtar |
| 98 | 2 | [jasontaylordev/CleanArchitecture](https://github.com/jasontaylordev/CleanArchitecture) | dotnet | örnek | sqlite | kolay | projection_breaks | – | başlatma: marker parola kuralına uymuyor (`src/Infrastructure/Data/ApplicationDbContextInitialiser.cs`) |
| 99 | 2 | [pressly/goose](https://github.com/pressly/goose) | go | CLI | sqlite | kolay | proxy_stress | geçti +host | ek host: 1 |
| 100 | 2 | [odan/slim4-skeleton](https://github.com/odan/slim4-skeleton) | php | örnek | mysql | kolay | proxy_stress | çözüldü +host | DB login: mysql, ek host: 2 |
| 101 | 3 | [alan2207/bulletproof-react](https://github.com/alan2207/bulletproof-react) | node | örnek | – | kolay | proxy_stress | – | ek host: 2 |
| 102 | 3 | [fastify/fastify](https://github.com/fastify/fastify) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 103 | 3 | [plaid/quickstart](https://github.com/plaid/quickstart) | node | örnek | – | orta | proxy_stress | – | ek host: 2, dış API |
| 104 | 3 | [ether/etherpad-lite](https://github.com/ether/etherpad-lite) | node | ürün | – | kolay | projection_breaks | geçti | derleme: marker değerin dışına taşıyor (`admin/src/pages/LoginScreen.tsx`); derleme: metinden öğrenilen kelime gizleniyor (`src/static/js/AttributePool.ts`); +2 |
| 105 | 3 | [excalidraw/excalidraw](https://github.com/excalidraw/excalidraw) | node | ürün | – | kolay | projection_breaks | geçti | kurulum: `.git` klasörü yok (`package.json`) |
| 106 | 3 | [brocoders/nestjs-boilerplate](https://github.com/brocoders/nestjs-boilerplate) | node | API | postgres | orta | projection_breaks | geçti | başlatma: kod iç host adı sanılıyor (`src/files/files.module.ts`); başlatma: kod parola/token sanılıyor (`src/config/config.type.ts`); +2 |
| 107 | 3 | [clerk/clerk-nextjs-app-quickstart](https://github.com/clerk/clerk-nextjs-app-quickstart) | node | örnek | – | orta | projection_breaks | geçti | başlatma: marker anahtarın biçimine uymuyor (`.env.local`) |
| 108 | 3 | [danny-avila/LibreChat](https://github.com/danny-avila/LibreChat) | node | ürün | mongodb | orta | projection_breaks | – | derleme: anahtar başlığından sonraki kod gizleniyor (`packages/data-provider/src/models.ts`); derleme: kod iç host adı sanılıyor (`packages/data-provider/src/config.ts`) |
| 109 | 3 | [jsdom/jsdom](https://github.com/jsdom/jsdom) | node | kütüphane | – | orta | projection_breaks | geçti | kurulum: sayı kart numarası sanılıyor (`lib/jsdom/living/css/utils/color-spaces.js`) |
| 110 | 3 | [mikro-orm/nestjs-realworld-example-app](https://github.com/mikro-orm/nestjs-realworld-example-app) | node | örnek | mysql | orta | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`src/user/user.decorator.ts`) |
| 111 | 3 | [panva/node-oidc-provider](https://github.com/panva/node-oidc-provider) | node | kütüphane | – | orta | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`lib/helpers/defaults.js`) |
| 112 | 3 | [probot/probot](https://github.com/probot/probot) | node | kütüphane | – | orta | projection_breaks | geçti | derleme: marker değerin dışına taşıyor (`src/apps/setup.ts`) |
| 113 | 3 | [taskforcesh/bullmq](https://github.com/taskforcesh/bullmq) | node | kütüphane | postgres, redis | orta | projection_breaks | takıldı | derleme: anahtar başlığından sonraki kod gizleniyor (`src/commands/script-loader.ts`); başlatma: kod iç host adı sanılıyor (`src/classes/worker.ts`) |
| 114 | 3 | [timlrx/tailwind-nextjs-starter-blog](https://github.com/timlrx/tailwind-nextjs-starter-blog) | node | web | – | orta | projection_breaks | geçti | kurulum: kod parola/token sanılıyor (`.yarn/releases/yarn-3.6.1.cjs`) |
| 115 | 3 | [toss/es-toolkit](https://github.com/toss/es-toolkit) | node | kütüphane | – | orta | projection_breaks | geçti | kurulum: anahtar başlığından sonraki kod gizleniyor (`.yarn/releases/yarn-4.12.0.cjs`); kurulum: kod parola/token sanılıyor (`.yarn/releases/yarn-4.12.0.cjs`) |
| 116 | 3 | [WiseLibs/better-sqlite3](https://github.com/WiseLibs/better-sqlite3) | node | kütüphane | sqlite | orta | projection_breaks | geçti | derleme: kod parola/token sanılıyor (`deps/sqlite3/sqlite3.c`); derleme: sayı kart numarası sanılıyor (`deps/sqlite3/sqlite3.c`) |
| 117 | 3 | [graphile/starter](https://github.com/graphile/starter) | node | monorepo | postgres | zor | projection_breaks | geçti | kurulum: kod parola/token sanılıyor (`.yarn/releases/yarn-3.4.1.cjs`); derleme: marker değerin dışına taşıyor (`scripts/setup_db.js`); +1 |
| 118 | 3 | [n8n-io/n8n](https://github.com/n8n-io/n8n) | node | monorepo | sqlite | zor | projection_breaks | – | kurulum: sıradan kelime parola sanılıyor (`pnpm-workspace.yaml`); kurulum: anahtar başlığından sonraki kod gizleniyor (`patches/@mapbox__node-pre-gyp@2.0.3.patch`); +2 |
| 119 | 3 | [nodejs/nodejs.org](https://github.com/nodejs/nodejs.org) | node | monorepo | – | zor | projection_breaks | geçti | başlatma: Node proxy sertifikasını görmüyor (`package.json`) |
| 120 | 3 | [outline/outline](https://github.com/outline/outline) | node | ürün | postgres, redis | zor | projection_breaks | takıldı | kurulum: paket adı ya da sürümü sır sanılıyor (`yarn.lock`); derleme: anahtar başlığından sonraki kod gizleniyor (`server/env.ts`); +3 |
| 121 | 3 | [shadcn-ui/taxonomy](https://github.com/shadcn-ui/taxonomy) | node | fullstack | mysql | zor | projection_breaks | geçti | başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 122 | 3 | [typeorm/typeorm](https://github.com/typeorm/typeorm) | node | kütüphane | mariadb, mysql, postgres | zor | projection_breaks | 1 onay | derleme: kod parola/token sanılıyor (`packages/typeorm/src/driver/postgres/PostgresDriver.ts`) |
| 123 | 3 | [sinaptik-ai/pandas-ai](https://github.com/sinaptik-ai/pandas-ai) | python | kütüphane | – | orta | proxy_stress | geçti | ek host: 1, testler bozuluyor |
| 124 | 3 | [rasbt/LLMs-from-scratch](https://github.com/rasbt/LLMs-from-scratch) | python | örnek | – | zor | proxy_stress | geçti | ek host: 4 |
| 125 | 3 | [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) | python | kütüphane | – | kolay | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); başlatma: anahtar başlığından sonraki kod gizleniyor (`jwt/algorithms.py`) |
| 126 | 3 | [psf/requests](https://github.com/psf/requests) | python | kütüphane | – | kolay | projection_breaks | takıldı | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`) |
| 127 | 3 | [searxng/searxng](https://github.com/searxng/searxng) | python | ürün | – | kolay | projection_breaks | geçti | başlatma: kod iç host adı sanılıyor (`searx/network/__init__.py`) |
| 128 | 3 | [web-push-libs/pywebpush](https://github.com/web-push-libs/pywebpush) | python | kütüphane | – | kolay | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`) |
| 129 | 3 | [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) | python | CLI | – | kolay | projection_breaks | – | başlatma: anahtar başlığından sonraki kod gizleniyor (`detect_secrets/main.py`) |
| 130 | 3 | [holoviz/lumen](https://github.com/holoviz/lumen) | python | kütüphane | – | orta | projection_breaks | takıldı | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); kurulum: `.git` klasörü yok (`pyproject.toml`) |
| 131 | 3 | [koldakov/futuramaapi](https://github.com/koldakov/futuramaapi) | python | API | postgres, redis | orta | projection_breaks | geçti | başlatma: e-posta yerine geçersiz marker (`.env`); başlatma: sıradan ayar sır sanılıyor (`.env`) |
| 132 | 3 | [langchain-ai/react-agent](https://github.com/langchain-ai/react-agent) | python | örnek | – | orta | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`) |
| 133 | 3 | [MasterGroosha/telegram-casino-bot](https://github.com/MasterGroosha/telegram-casino-bot) | python | örnek | redis | orta | projection_breaks | geçti | başlatma: marker anahtarın biçimine uymuyor (`settings.example.toml`) |
| 134 | 3 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | python | ürün | postgres, redis | orta | projection_breaks | – | başlatma: kod iç host adı sanılıyor (`netbox/netbox/config/__init__.py`); başlatma: Git'in yok saydığı dosya gitmiyor (`.gitignore`); +1 |
| 135 | 3 | [pdm-project/pdm](https://github.com/pdm-project/pdm) | python | CLI | – | orta | projection_breaks | okundu | başlatma: kod iç host adı sanılıyor (`src/pdm/environments/__init__.py`) |
| 136 | 3 | [alltheplaces/alltheplaces](https://github.com/alltheplaces/alltheplaces) | python | CLI | – | zor | projection_breaks | – | başlatma: kod parola/token sanılıyor (`locations/spiders/century_21_us.py`); başlatma: kod iç host adı sanılıyor (`locations/spiders/kaiser_permanente_us.py`) |
| 137 | 3 | [django/djangoproject.com](https://github.com/django/djangoproject.com) | python | web | postgres | zor | projection_breaks | takıldı +host | kurulum: reddedilen git komutu (`requirements/dev.txt`); kurulum: paket deposunun cevabı değişiyor (`djangoproject/templates/conduct/reporting.html`) |
| 138 | 3 | [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) | python | fullstack | postgres | zor | projection_breaks | geçti (bun) | başlatma: e-posta yerine geçersiz marker (`.env`) |
| 139 | 3 | [microsoft/graphrag](https://github.com/microsoft/graphrag) | python | monorepo | – | zor | projection_breaks | – | kurulum: yazar e-postası yerine geçersiz marker (`packages/graphrag-cache/pyproject.toml`) |
| 140 | 3 | [simonw/llm-anthropic](https://github.com/simonw/llm-anthropic) | python | kütüphane | – | kolay | negative_control | geçti | İşi `api.anthropic.com`'u çağırmak, proxy bu adresi hiç açmıyor |
| 141 | 3 | [pypi/warehouse](https://github.com/pypi/warehouse) | python | web | opensearch, postgres, redis | zor | negative_control | geçti | Kurulum bütünüyle Docker içinde; ayrıca kod da bozuluyor, temiz bir kontrol değil |
| 142 | 3 | [jtv/libpqxx](https://github.com/jtv/libpqxx) | c_cpp | kütüphane | postgres | orta | proxy_stress | – | DB login: postgres |
| 143 | 3 | [valkey-io/valkey](https://github.com/valkey-io/valkey) | c_cpp | API | – | kolay | projection_breaks | – | derleme: kod parola/token sanılıyor (`src/cli_common.h`); derleme: sayı kart numarası sanılıyor (`deps/jemalloc/include/jemalloc/internal/smoothstep.h`) |
| 144 | 3 | [drogonframework/drogon](https://github.com/drogonframework/drogon) | c_cpp | kütüphane | mysql, postgres, redis | zor | negative_control | – | `trantor` submodule'ü sandbox'a gelmiyor, git de çekmesine izin vermiyor |
| 145 | 3 | [bchavez/Bogus](https://github.com/bchavez/Bogus) | dotnet | kütüphane | – | kolay | projection_breaks | – | derleme: kod iç host adı sanılıyor (`Source/Bogus/Bson/Bson.cs`) |
| 146 | 3 | [Kareadita/Kavita](https://github.com/Kareadita/Kavita) | dotnet | ürün | sqlite | orta | projection_breaks | geçti (npm) | derleme: kod iç host adı sanılıyor (`Kavita.Services/TaskScheduler.cs`); derleme: kod parola/token sanılıyor (`Kavita.Services/TokenService.cs`) |
| 147 | 3 | [fullstackhero/dotnet-starter-kit](https://github.com/fullstackhero/dotnet-starter-kit) | dotnet | monorepo | postgres | zor | projection_breaks | – | derleme: kod iç host adı sanılıyor (`src/BuildingBlocks/Caching/ObservableHybridCache.cs`); derleme: kod parola/token sanılıyor (`src/Modules/Identity/Modules.Identity/Authorization/RequiredPermissionAuthorizationHandler.cs`) |
| 148 | 3 | [dotnet/eShop](https://github.com/dotnet/eShop) | dotnet | monorepo | postgres, rabbitmq, redis | zor | negative_control | – | Aspire servisleri container olarak açıyor, sandbox'ta Docker yok |
| 149 | 3 | [elixirschool/school_house](https://github.com/elixirschool/school_house) | elixir | web | – | kolay | projection_breaks | geçti (npm) +host | kurulum: Git'in yok saydığı dosya gitmiyor (`Makefile`); başlatma: marker anahtarın biçimine uymuyor (`config/config.exs`) |
| 150 | 3 | [mindwendel/mindwendel](https://github.com/mindwendel/mindwendel) | elixir | web | postgres | orta | projection_breaks | proxy'siz de geçmiyor +host | başlatma: boş env satırları siliniyor (`config/runtime.exs`); başlatma: marker anahtarın biçimine uymuyor (`.env.default`) |
| 151 | 3 | [hexpm/hexpm](https://github.com/hexpm/hexpm) | elixir | web | postgres | zor | projection_breaks | – | kurulum: kod iç host adı sanılıyor (`config/config.exs`); kurulum: kod parola/token sanılıyor (`lib/hexpm/accounts/key_grantor.ex`); +1 |
| 152 | 3 | [plausible/analytics](https://github.com/plausible/analytics) | elixir | ürün | clickhouse, postgres | zor | projection_breaks | geçti (npm) +host | derleme: kod iç host adı sanılıyor (`lib/plausible_web/router.ex`); derleme: anahtar başlığından sonraki kod gizleniyor (`extra/lib/plausible/auth/sso/saml_config.ex`); +4 |
| 153 | 3 | [charmbracelet/crush](https://github.com/charmbracelet/crush) | go | CLI | – | kolay | projection_breaks | takıldı +host | kurulum: anahtar başlığından sonraki kod gizleniyor (`internal/redact/redact_window_test.go`); derleme: kod parola/token sanılıyor (`internal/config/config.go`); +1 |
| 154 | 3 | [go-task/task](https://github.com/go-task/task) | go | CLI | – | kolay | projection_breaks | geçti +host | derleme: kod iç host adı sanılıyor (`help.go`) |
| 155 | 3 | [jesseduffield/lazygit](https://github.com/jesseduffield/lazygit) | go | CLI | – | kolay | projection_breaks | geçti | derleme: sayı kart numarası sanılıyor (`vendor/github.com/lucasb-eyer/go-colorful/colors.go`); derleme: kod parola/token sanılıyor (`vendor/github.com/stefanhaller/tcell/v3/vt/key.go`) |
| 156 | 3 | [mikefarah/yq](https://github.com/mikefarah/yq) | go | CLI | – | kolay | projection_breaks | geçti | derleme: kod iç host adı sanılıyor (`pkg/yqlib/decoder_xml.go`) |
| 157 | 3 | [getsops/sops](https://github.com/getsops/sops) | go | CLI | – | orta | projection_breaks | takıldı +host | kurulum: bir sırrın parçası kodda da geçiyor (`age/keysource_test.go`); derleme: kod parola/token sanılıyor (`age/encrypted_keys.go`); +1 |
| 158 | 3 | [go-admin-team/go-admin](https://github.com/go-admin-team/go-admin) | go | API | mysql | orta | projection_breaks | geçti +host | derleme: kod iç host adı sanılıyor (`app/other/apis/sys_server_monitor.go`); başlatma: örnek verideki parola özeti marker (`config/db.sql`) |
| 159 | 3 | [miniflux/v2](https://github.com/miniflux/v2) | go | ürün | postgres | orta | projection_breaks | geçti | derleme: kod iç host adı sanılıyor (`internal/timezone/timezone.go`); derleme: kod parola/token sanılıyor (`internal/ui/webauthn.go`) |
| 160 | 3 | [authelia/authelia](https://github.com/authelia/authelia) | go | ürün | sqlite | zor | projection_breaks | – | kurulum: sıradan ayar sır sanılıyor (`web/package.json`); kurulum: sıradan kelime parola sanılıyor (`web/pnpm-lock.yaml`); +5 |
| 161 | 3 | [flipped-aurora/gin-vue-admin](https://github.com/flipped-aurora/gin-vue-admin) | go | fullstack | mysql | zor | projection_breaks | geçti +host | derleme: kod parola/token sanılıyor (`server/plugin/email/main.go`) |
| 162 | 3 | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | go | CLI | – | zor | projection_breaks | geçti +host | derleme: marker değerin dışına taşıyor (`cmd/generate/config/rules/aws.go`) |
| 163 | 3 | [go-gitea/gitea](https://github.com/go-gitea/gitea) | go | ürün | sqlite | zor | projection_breaks | takıldı +host | kurulum: paket deposunun cevabı değişiyor (`.mailmap`); derleme: anahtar başlığından sonraki kod gizleniyor (`cmd/web.go`); +2 |
| 164 | 3 | [techschool/simplebank](https://github.com/techschool/simplebank) | go | API | postgres, redis | zor | projection_breaks | geçti +host | derleme: kod iç host adı sanılıyor (`gapi/rpc_create_user.go`); başlatma: marker anahtarın biçimine uymuyor (`app.env`) |
| 165 | 3 | [evrone/go-clean-template](https://github.com/evrone/go-clean-template) | go | örnek | nats, postgres, rabbitmq | zor | negative_control | geçti +host | RabbitMQ ve NATS login'i şart, proxy ikisini de desteklemiyor |
| 166 | 3 | [gotson/komga](https://github.com/gotson/komga) | jvm | ürün | sqlite | orta | projection_breaks | takıldı (tek paket) | kurulum: sürüm numarası IP sanılıyor (`gradle/libs.versions.toml`); derleme: kod parola/token sanılıyor (`komga/src/main/kotlin/org/gotson/komga/domain/model/Library.kt`); +1 |
| 167 | 3 | [nomisRev/ktor-arrow-example](https://github.com/nomisRev/ktor-arrow-example) | jvm | API | postgres | orta | projection_breaks | takıldı (tek paket) | kurulum: sürüm numarası IP sanılıyor (`settings.gradle.kts`); derleme: kod parola/token sanılıyor (`src/main/kotlin/io/github/nomisrev/users/UserPersistence.kt`); +1 |
| 168 | 3 | [codeigniter4/CodeIgniter4](https://github.com/codeigniter4/CodeIgniter4) | php | kütüphane | – | kolay | projection_breaks | çözüldü +host | başlatma: kod parola/token sanılıyor (`system/Superglobals.php`) |
| 169 | 3 | [composer/packagist](https://github.com/composer/packagist) | php | web | mysql, redis | zor | projection_breaks | takıldı +host | kurulum: yazar e-postası yerine geçersiz marker (`composer.json`); kurulum: boş env satırları siliniyor (`.env`); +1 |
| 170 | 3 | [firefly-iii/firefly-iii](https://github.com/firefly-iii/firefly-iii) | php | ürün | mysql | zor | projection_breaks | takıldı +host | kurulum: yazar e-postası yerine geçersiz marker (`composer.json`); kurulum: kod parola/token sanılıyor (`config/app.php`); +3 |
| 171 | 3 | [api-platform/demo](https://github.com/api-platform/demo) | php | fullstack | keycloak, postgres, redis | zor | negative_control | – | Tek belgelenmiş kurulum Docker Compose, sandbox'ta Docker yok |
| 172 | 3 | [stripe-samples/accept-a-payment](https://github.com/stripe-samples/accept-a-payment) | polyglot | örnek | – | orta | negative_control | geçti (pip) | Webhook dışarıda gerçek sırla imzalanıyor, proxy HMAC imzasını bilmiyor; sayfa açılır, webhook 500 döner |
| 173 | 3 | [huginn/huginn](https://github.com/huginn/huginn) | ruby | ürün | mysql | orta | projection_breaks | 3 onay | başlatma: kod sır sanılıyor (`config/initializers/devise.rb`); başlatma: sıradan ayar sır sanılıyor (`config/routes.rb`) |
| 174 | 3 | [lobsters/lobsters](https://github.com/lobsters/lobsters) | ruby | web | sqlite | orta | projection_breaks | yavaş | kurulum: kod iç host adı sanılıyor (`lib/tasks/build.rake`); başlatma: marker anahtarın biçimine uymuyor (`.github/workflows/check/master.key`) |
| 175 | 3 | [mastodon/mastodon](https://github.com/mastodon/mastodon) | ruby | ürün | postgres, redis | zor | projection_breaks | yavaş | kurulum: reddedilen git komutu (`Gemfile.lock`); kurulum: paket adı ya da sürümü sır sanılıyor (`yarn.lock`); +1 |
| 176 | 3 | [pglombardo/PasswordPusher](https://github.com/pglombardo/PasswordPusher) | ruby | ürün | – | zor | projection_breaks | yavaş | kurulum: reddedilen git komutu (`Gemfile.lock`); kurulum: IP aralığı bozuluyor (`lib/password_pusher/trusted_proxies.rb`); +2 |
| 177 | 3 | [TheOdinProject/theodinproject](https://github.com/TheOdinProject/theodinproject) | ruby | web | postgres, redis | zor | projection_breaks | geçti | kurulum: kod parola/token sanılıyor (`.yarn/releases/yarn-4.4.0.cjs`); kurulum: kod iç host adı sanılıyor (`lib/tasks/spec.rake`); +1 |
| 178 | 3 | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | rust | ürün | postgres | orta | projection_breaks | takıldı | kurulum: bir sırrın parçası kodda da geçiyor (`Cargo.toml`); kurulum: paket adı ya da sürümü sır sanılıyor (`Cargo.toml`); +1 |
| 179 | 3 | [helix-editor/helix](https://github.com/helix-editor/helix) | rust | CLI | – | orta | projection_breaks | geçti | derleme: kod parola/token sanılıyor (`helix-lsp-types/src/progress.rs`) |
| 180 | 3 | [rust-lang/bors](https://github.com/rust-lang/bors) | rust | API | postgres | orta | projection_breaks | geçti +host | derleme: kod parola/token sanılıyor (`src/ec2/mod.rs`); derleme: URL'deki yer tutucu parola sanılıyor (`src/bors/gitops.rs`) |
| 181 | 3 | [rust-lang/triagebot](https://github.com/rust-lang/triagebot) | rust | API | postgres | orta | projection_breaks | geçti +host | derleme: kod parola/token sanılıyor (`src/github/client.rs`) |
| 182 | 3 | [LukeMathWalker/zero-to-production](https://github.com/LukeMathWalker/zero-to-production) | rust | API | postgres, redis | zor | projection_breaks | geçti | derleme: kod parola/token sanılıyor (`src/authentication/password.rs`); başlatma: e-posta yerine geçersiz marker (`configuration/base.yaml`) |
| 183 | 3 | [rust-lang/crates.io](https://github.com/rust-lang/crates.io) | rust | fullstack | postgres | zor | projection_breaks | geçti +host | derleme: kod iç host adı sanılıyor (`src/openapi.rs`); derleme: kod parola/token sanılıyor (`crates/crates_io_index/src/repo.rs`); +1 |
| 184 | 3 | [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 185 | 3 | [koajs/koa](https://github.com/koajs/koa) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 186 | 3 | [sveltejs/realworld](https://github.com/sveltejs/realworld) | node | fullstack | – | kolay | proxy_stress | proxy'siz de geçmiyor | ek host: 1 |
| 187 | 3 | [whitequark/ipaddr.js](https://github.com/whitequark/ipaddr.js) | node | kütüphane | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 188 | 3 | [brianc/node-postgres](https://github.com/brianc/node-postgres) | node | kütüphane | postgres | zor | proxy_stress | geçti | DB login: postgres, testler bozuluyor |
| 189 | 3 | [expressjs/express](https://github.com/expressjs/express) | node | kütüphane | – | kolay | projection_breaks | takıldı | kurulum: paket adı ya da sürümü sır sanılıyor (`package.json`) |
| 190 | 3 | [faker-js/faker](https://github.com/faker-js/faker) | node | kütüphane | – | orta | projection_breaks | geçti | derleme: reddedilen git komutu (`package.json`) |
| 191 | 3 | [mariadb-corporation/mariadb-connector-nodejs](https://github.com/mariadb-corporation/mariadb-connector-nodejs) | node | kütüphane | mariadb | orta | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`lib/misc/errors.js`) |
| 192 | 3 | [notiz-dev/nestjs-prisma-starter](https://github.com/notiz-dev/nestjs-prisma-starter) | node | API | postgres | orta | projection_breaks | geçti | başlatma: e-posta yerine geçersiz marker (`graphql/auth.graphql`); başlatma: örnek verideki parola özeti marker (`prisma/seed.ts`) |
| 193 | 3 | [socketio/socket.io-redis-adapter](https://github.com/socketio/socket.io-redis-adapter) | node | kütüphane | redis | orta | projection_breaks | geçti | derleme: kod iç host adı sanılıyor (`lib/index.ts`) |
| 194 | 3 | [ageron/handson-ml3](https://github.com/ageron/handson-ml3) | python | örnek | – | orta | proxy_stress | – | ek host: 3 |
| 195 | 3 | [duo-labs/py_webauthn](https://github.com/duo-labs/py_webauthn) | python | kütüphane | – | kolay | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); başlatma: kod sır sanılıyor (`webauthn/helpers/verify_signature.py`); +1 |
| 196 | 3 | [pyauth/pyotp](https://github.com/pyauth/pyotp) | python | kütüphane | – | kolay | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); kurulum: `.git` klasörü yok (`pyproject.toml`) |
| 197 | 3 | [sqlfluff/sqlfluff](https://github.com/sqlfluff/sqlfluff) | python | CLI | – | kolay | projection_breaks | takıldı | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); başlatma: kod iç host adı sanılıyor (`src/sqlfluff/core/rules/crawlers.py`) |
| 198 | 3 | [Aider-AI/aider](https://github.com/Aider-AI/aider) | python | CLI | – | orta | projection_breaks | geçti | kurulum: `.git` klasörü yok (`pyproject.toml`); başlatma: marker değerin dışına taşıyor (`aider/onboarding.py`) |
| 199 | 3 | [igorbenav/FastAPI-boilerplate](https://github.com/igorbenav/FastAPI-boilerplate) | python | API | postgres, redis | orta | projection_breaks | takıldı | kurulum: yazar e-postası yerine geçersiz marker (`backend/pyproject.toml`); başlatma: kod iç host adı sanılıyor (`backend/src/infrastructure/config/base.py`); +2 |
| 200 | 3 | [psycopg/psycopg](https://github.com/psycopg/psycopg) | python | kütüphane | postgres | orta | projection_breaks | geçti | kurulum: yazar e-postası yerine geçersiz marker (`psycopg/pyproject.toml`); başlatma: kod iç host adı sanılıyor (`psycopg/psycopg/pq/pq_ctypes.py`) |
| 201 | 3 | [python-discord/site](https://github.com/python-discord/site) | python | web | postgres | orta | projection_breaks | geçti | başlatma: marker anahtarın biçimine uymuyor (`manage.py`) |
| 202 | 3 | [fastapi-practices/fastapi_best_architecture](https://github.com/fastapi-practices/fastapi_best_architecture) | python | API | postgres, redis | zor | projection_breaks | takıldı (tek paket) | kurulum: yazar e-postası yerine geçersiz marker (`pyproject.toml`); kurulum: sürüm numarası IP sanılıyor (`requirements.txt`); +4 |
| 203 | 3 | [insistence/RuoYi-Vue3-FastAPI](https://github.com/insistence/RuoYi-Vue3-FastAPI) | python | fullstack | mysql, redis | zor | projection_breaks | geçti | başlatma: kod sır sanılıyor (`ruoyi-fastapi-backend/config/env.py`); başlatma: sıradan ayar sır sanılıyor (`ruoyi-fastapi-backend/.env.dev`); +1 |
| 204 | 3 | [litestar-org/litestar-fullstack](https://github.com/litestar-org/litestar-fullstack) | python | fullstack | postgres | zor | projection_breaks | geçti | başlatma: kod parola/token sanılıyor (`src/py/app/domain/accounts/services/_user.py`) |
| 205 | 3 | [paperless-ngx/paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) | python | ürün | redis, sqlite | zor | projection_breaks | takıldı (tek paket) | kurulum: sürüm numarası IP sanılıyor (`uv.lock`); başlatma: kod parola/token sanılıyor (`src/paperless/migrations/0001_initial.py`); +3 |
| 206 | 3 | [father-bot/chatgpt_telegram_bot](https://github.com/father-bot/chatgpt_telegram_bot) | python | ürün | mongodb | orta | negative_control | geçti | Tek belgelenmiş yol docker-compose; elle kurulumda ayar dosyası sandbox'a gitmiyor |
| 207 | 3 | [ccache/ccache](https://github.com/ccache/ccache) | c_cpp | CLI | – | orta | should_pass | – | – |
| 208 | 3 | [memcached/memcached](https://github.com/memcached/memcached) | c_cpp | API | – | kolay | proxy_stress | – | testler bozuluyor |
| 209 | 3 | [jellyfin/jellyfin](https://github.com/jellyfin/jellyfin) | dotnet | ürün | sqlite | orta | projection_breaks | – | derleme: kod parola/token sanılıyor (`Jellyfin.Api/Controllers/ClientLogController.cs`); derleme: kod iç host adı sanılıyor (`MediaBrowser.Providers/Plugins/Tmdb/TV/TmdbEpisodeProvider.cs`) |
| 210 | 3 | [kgrzybek/modular-monolith-with-ddd](https://github.com/kgrzybek/modular-monolith-with-ddd) | dotnet | monorepo | mssql | zor | negative_control | – | SQL Server login'i şart, proxy desteklemiyor |
| 211 | 3 | [thechangelog/changelog.com](https://github.com/thechangelog/changelog.com) | elixir | web | postgres | zor | projection_breaks | – | kurulum: kod iç host adı sanılıyor (`config/config.exs`) |
| 212 | 3 | [sosedoff/pgweb](https://github.com/sosedoff/pgweb) | go | web | postgres | orta | proxy_stress | geçti | DB login: postgres, testler bozuluyor |
| 213 | 3 | [goravel/goravel](https://github.com/goravel/goravel) | go | web | postgres | orta | projection_breaks | geçti | başlatma: boş env satırları siliniyor (`.env`) |
| 214 | 3 | [learning-cloud-native-go/myapp](https://github.com/learning-cloud-native-go/myapp) | go | API | postgres | orta | projection_breaks | geçti | derleme: kod iç host adı sanılıyor (`cmd/app/main.go`) |
| 215 | 3 | [hashicorp/terraform-provider-aws](https://github.com/hashicorp/terraform-provider-aws) | go | CLI | – | zor | projection_breaks | – | kurulum: bir sırrın parçası kodda da geçiyor (`internal/service/sts/caller_identity_data_source.go`); derleme: anahtar başlığından sonraki kod gizleniyor (`internal/types/aws_region.go`); +1 |
| 216 | 3 | [spring-petclinic/spring-petclinic-microservices](https://github.com/spring-petclinic/spring-petclinic-microservices) | jvm | monorepo | – | zor | proxy_stress | geçti | ek host: 1 |
| 217 | 3 | [odrotbohm/spring-restbucks](https://github.com/odrotbohm/spring-restbucks) | jvm | örnek | h2 | kolay | projection_breaks | geçti | derleme: kod iç host adı sanılıyor (`server/src/test/java/de/odrotbohm/restbucks/ModularityTests.java`) |
| 218 | 3 | [auth0/java-jwt](https://github.com/auth0/java-jwt) | jvm | kütüphane | – | zor | projection_breaks | – | derleme: `gradle-wrapper.jar` yok (`gradle/wrapper/gradle-wrapper.jar`) |
| 219 | 3 | [lavalink-devs/Lavalink](https://github.com/lavalink-devs/Lavalink) | jvm | ürün | – | zor | projection_breaks | – | derleme: kod parola/token sanılıyor (`build.gradle.kts`); derleme: `.git` klasörü yok (`build.gradle.kts`); +1 |
| 220 | 3 | [Stirling-Tools/Stirling-PDF](https://github.com/Stirling-Tools/Stirling-PDF) | jvm | ürün | – | zor | projection_breaks | – | derleme: anahtar başlığından sonraki kod gizleniyor (`app/proprietary/src/main/java/stirling/software/proprietary/policy/webhook/WebhookIds.java`); derleme: sürüm numarası IP sanılıyor (`app/core/build.gradle`); +2 |
| 221 | 3 | [firebase/php-jwt](https://github.com/firebase/php-jwt) | php | kütüphane | – | orta | projection_breaks | takıldı +host | kurulum: yazar e-postası yerine geçersiz marker (`composer.json`); kurulum: anahtar başlığından sonraki kod gizleniyor (`composer.json`) |
| 222 | 3 | [monicahq/monica](https://github.com/monicahq/monica) | php | ürün | sqlite | orta | projection_breaks | – | başlatma: ilk projeksiyon süreye sığmıyor; başlatma: sıradan kelime parola sanılıyor (`app/Models/User.php`) |
| 223 | 3 | [chatwoot/chatwoot](https://github.com/chatwoot/chatwoot) | ruby | ürün | postgres, redis | zor | projection_breaks | yavaş | kurulum: sürüm numarası IP sanılıyor (`Gemfile`); kurulum: `.git` klasörü yok (`package.json`); +4 |
| 224 | 3 | [openstreetmap/openstreetmap-website](https://github.com/openstreetmap/openstreetmap-website) | ruby | web | postgres | zor | projection_breaks | yavaş | kurulum: reddedilen git komutu (`Gemfile.lock`); kurulum: sıradan ayar sır sanılıyor (`config/wiki_pages.yml`) |
| 225 | 3 | [starship/starship](https://github.com/starship/starship) | rust | CLI | – | kolay | proxy_stress | geçti | testler bozuluyor |
| 226 | 3 | [atuinsh/atuin](https://github.com/atuinsh/atuin) | rust | CLI | postgres, sqlite | orta | projection_breaks | geçti | derleme: anahtar başlığından sonraki kod gizleniyor (`crates/atuin-common/build.rs`); derleme: kod parola/token sanılıyor (`crates/atuin-common/src/secrets/structural.rs`); +1 |

## Nasıl ölçüldü

1. **Projeksiyon.** Her repo sabitlenen commit'te indirildi, sandbox'a gidecek kopyası proxy'nin kendi koduyla üretildi ve gerçek dosyalarla satır satır karşılaştırıldı. Kurulum örnek env dosyasını kopyalatıyorsa aynısı kopyalanmış dosyayla da yapıldı.
2. **Karar.** Takılan her repoda bozulan dosya, satır ve onu okuyan kurulum adımı `repos.json`'da. 110 kararı ayrı bir inceleme çürütmeye çalıştı, 1'i düştü. Go, Rust, JVM ve .NET kırılmaları metinden okundu, derleyici çalıştırılmadı.
3. **Paket indirme.** 183 repoda paket indirmeyi denedim, önce proxy'siz, sonra proxy'nin gateway koduyla. 12 Composer reposunda yalnız sürüm çözümü denendi (`--dry-run`), 6 repoda tek bir bağımlılık. 24 repo takıldı, 4 repo onayla indi, 6 repoda indirme dakikalarca sürdü ya da bitmedi. Repo kodu ve paket script'leri hiç çalışmadı; derleme, veritabanı ve başlatma denenmedi. 3 repo (ixartz/Next-js-Boilerplate, mindwendel/mindwendel, sveltejs/realworld) sabitlenen commit'te proxy olmadan da kurulumdan geçmiyor.
4. **Kurulum adımları.** İlk 100 reponun README'den çıkardığım adımlarını repo dosyalarıyla karşılaştırdım: 46'sı doğruydu, 46'sında yanlış ya da eksik adım vardı, 7'sinde komutlar doğruydu ama kontrol veritabanı olmadan da geçiyordu, 1'i belirsiz kaldı. `setup.json` düzeltilmiş hali. Oradan rastgele 15 kart ikinci kez okundu, hepsi tuttu. Dalga 3'ün adımları hâlâ README'den.

## Dosyalar

- `setup.json`: ilk 100 repo için servis imajı, imaja eklenecek satırlar, env dosyası, adımlar (`{name, run, expect}`), policy ve proxy arkasında beklenen sonuç. Adımları `/workspace`'te `sh -c` ile çalıştır; login shell (`sh -l`) imaja eklenen araçları PATH'ten düşürür. Proxy'nin bozduğu yeri dolanan adım `workaround` alanında, asıl adımlarda değil.
- `PILOT.md`: ilk on projenin aynı bilgisi, okunur biçimde.
- `pins.txt`: dalgalara göre `owner/repo sha`.
- `repos.json`: repo başına her şey: bozulan satırlar, paket indirme sonucu, sırlar, `allow` ve `registries` listesi, kurulum adımları. `repos.csv`: aynısı tablo olarak.
- `FINDINGS.md`, `findings.json`: proxy'de bulunan hatalar ve kanıtları.
- `false-positives.csv`: proxy'nin kaynak kodda sır olmayan bir metni değiştirdiği yerler. YAML, JSON, SQL, shell ve `vendor/` altı yok. Satırları tek tek okumadım; regresyon testine almadan önce gözden geçir.

Marker kimlikleri (`__redacted_password_…__`) her açılışta değişiyor, bu yüzden dosyalarda kısaltıldı; `fp`'ye konsolun gösterdiği numarayı ver. Host ya da IP stand-in'inde numara kendiliğinden çıkmıyor: gerçek değeri (`time.Local` gibi) sandbox'ta yeni bir dosyaya yaz, konsol numarayı basar, `fp <numara>` değeri her yerde geri koyar (denenen 117 satırın 115'inde çalıştı).
