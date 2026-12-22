# Karar bekleyen konular

Son güncelleme: 2026-12-07. Her başlıkta şunlar var: şu anki durum, sorun, seçenekler ve her seçeneğin bedeli.
Bunların hiçbiri uygulanmadı ve burada karar verilmiyor. Hepsi kullanıcı kararı bekliyor.
Senaryo numaraları `docs/use-cases.md` içindeki numaralar.

## Karara bağlananlar ve bitenler

Önceki sürümde (2026-11-16, `linux-sandbox`) açık duran, artık kapanmış konular. Her biri tek satır.

- **SniffTimeout, 80/443'te ham tünel:** strict'te host `uninspected` değilse ham tünel kapatılıyor (`internal/gateway`). `uninspected` host'ta ham tünel bilerek açık.
- **Çalışan oturumda onay:** launcher console olarak ön planda kalıyor, `list` / `approve N` / `deny N` oturum sırasında veriliyor (`docs/opencode.md`). Bağlı olmayan geri koyma için onay kalıyor (kullanıcı kararı).
- **Store anahtarı:** macOS Keychain, Linux secret service ya da 0600 dosya; ilk açılışta kendiliğinden üretiliyor (D6, `internal/launch/keystore.go`).
- **node_modules ve büyük klasörler:** bağımlılık ve cache dizinleri taranmıyor, projeksiyona girmiyor (`docs/opencode.md`, "The faces").
- **discover'ı launch'a bağlamak:** launch workspace'te bulduklarını doğrudan şifreli store'a yazıyor, diske açık dosya yazılmıyor.
- **Git remote'ları:** D1. Açılıştaki `.git/config`'ten sabit, push taranıyor (`docs/git.md`).
- **Biçim koruyan stand-in:** D2 ve D3. IP, hostname, JWT, sertifika ve anahtar; parola ve token marker kalıyor (`internal/standin`). E-posta adresi de stand-in (2026-12-22): `e<12 hex>@redacted.example.com`; `@`'siz marker'ı Composer, setuptools, Django, Laravel ve Rails adres saymıyordu. Kişisel veri kuralı aynı: hiçbir isteğe gerçek adres konmuyor. Secret dosyasındaki (`.env`) adres, `noreply@` ve `example.com` dahil, eskisi gibi token; yalnızca biçimi adres. IP aralığının stand-in'i de aralık (2026-12-22): aynı uzunlukta, host bitleri sıfır; eskiden geniş aralık host bitli bir adrese, ikinci `/16` marker'a dönüyordu. Laravel'in `APP_KEY`'i de stand-in (2026-12-18): `base64:` ve gerçeğiyle aynı uzunlukta (32 ya da 16 bayt) başka bir anahtar; marker'la Laravel anahtar uzunluğu hatası veriyordu.
- **Kimlik broker'ları:** D4. OAuth form alanları, `aud`'a bağlı JWT, SigV4, service account assertion'ı (`internal/egress`).
- **Akışlar:** D5. exec ve log redakte; port-forward, gRPC, `kubectl cp` yalnızca `uninspected` host'a.
- **Helm release'leri:** proxy yazma yolunda gerçek değerleri geri koyuyor, yalnızca geldiği cluster'a (`internal/egress/kubehelm.go`).
- **Loopback ve herkesin adresleri:** loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), `localhost` ve Docker'ın varsayılan bridge gateway'i (`172.17.0.1`) sır değil: tespit edilmiyor, store'a girmiyor, stand-in almıyor. Eski store'da kalmış olanı da eşleşmiyor (`store.NonSecret`). 6. başlığın A seçeneğiydi. Herkesin bildiği adresler de öyle (2026-12-18): Google, Cloudflare, Quad9 ve OpenDNS resolver'ları, dokümantasyon aralıkları (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), broadcast, multicast ve metadata adresi `169.254.169.254` (gateway ona yine bağlanmıyor). Kimsenin ağı olamayacak kadar geniş aralıklar da öyle (`/0`-`/6`, 2026-12-22: `128.0.0.0/1`; bu uzunlukta her birine ayrı stand-in yetmiyor). Private aralıklar sır kalıyor.
- **Açıkta bilinen değer:** IP ve host adı not (`NOTICE`), diğer türler alarm (`alarm.InClear`). DNS sorgusunda ve gateway'de açıkça geçen bilinen ad yine alarm: model bir stand-in'i "düzeltip" gerçek adı tahmin etmiş olabilir (kullanıcı kararı).
- **İç içe repoda commit kimliği:** commit o reponun kendi `.git/config`'indeki `user.name` / `user.email` ile, yoksa host'unkiyle atılıyor (`76fd0ef`, `docs/git.md`).
- **`make e2e` ve k3s imajı:** `rancher/k3s:v1.37.2-k3s1` için tek seferlik izinle koşuldu, 18/18 geçti.
- **k3s'e client sertifikası:** k3s'in 6443'teki listener'ı CA adı göndermiyor; proxy boş listeyi "her issuer" sayıyor, host bağlaması aynı (`ae87686`).
- **Veritabanı desteğinin kapsamı:** yalnızca sandbox'taki uygulama için, yalnızca login, fazla soyutlama olmadan (`docs/database.md`). Postgres, Redis ve MySQL/MariaDB yazıldı; SQL Server ve MongoDB yok.
- **MCP server'ları:** bizim işimiz değil. Veritabanına sorgu atmak isteyen kullanıcıya kendi MCP server'ı önerilir; yazmıyoruz, yönetmiyoruz.
- **`47be686` commit mesajı:** o commit `complete`'te yok, konu bu hat için geçersiz.

---

## 1. Veritabanı sonuçlarını gizlemek

**Şu an:** Postgres, Redis ve MySQL/MariaDB'de proxy yalnızca login'i yapıyor, sonrası olduğu gibi geçiyor (`docs/database.md`). Satırlar sandbox'a açık geliyor.

**Sorun:** Login çalışınca tablodaki gerçek veri sandbox'a girer; agent ekrana basarsa modele gider. Gizlemek ise sonucu okuyan uygulamayı bozabilir.

**Durum:** Kullanıcı kararıyla ertelendi (2026-12-07). Gerekçe ve bedeller `docs/database.md` 4 ve 5'te.

---

## 2. Gizli iç host ve ProxyJump

**Şu an:** İç hostname (`db7.internal`) sandbox'ta stand-in (`h<hex>.redacted.test`). Sandbox doğrudan bağlanınca proxy çözüyor. `ssh -J bastion` ya da `ProxyJump` ile ad bastion'a SSH'ın içinde gidiyor; SSH ham tünel olduğu için proxy onu çeviremiyor, bastion adı çözemiyor. `live-misc`'te KNOWN GAP (119).

**Sorun:** Bastion arkasındaki host'a hazır `~/.ssh/config` ile gidilemiyor. Aynı şey `ssh -L` ile iç ada tünel açarken de geçerli (120).

**Seçenekler:**
- **A. Proxy'de SSH'ı sonlandırmak.** Proxy bastion'a kendi bağlanıyor, `direct-tcpip` isteğindeki stand-in'i gerçek ada çeviriyor. Artısı: stock config çalışır, SSH içeriği de denetlenebilir hale gelir. Eksisi: SSH artık uçtan uca değil, proxy'de bir SSH sunucusu ve istemcisi; büyük iş.
- **B. Mount'lu `ssh_config`'te `HostName` satırlarını gizlememek.** Artısı: küçük değişiklik. Eksisi: iç adlar sandbox'a ve modele açık gider; ad başka yerde geçince yine stand-in olur ve tutarsızlık çıkar.
- **C. ProxyJump'ı proxy tarafında açmak:** iç host `allow`'a yazılır, proxy ona bastion üzerinden bağlanır, sandbox doğrudan bağlandığını sanır. Artısı: ad gizli kalır. Eksisi: policy'ye "şu host'a şu bastion üzerinden" kuralı gerekir; `ssh -J` komutu sandbox'ta yine çalışmaz, agent'a söylenmesi gerekir.
- **D. Olduğu gibi kalsın.** Bastion'ın kendisi çalışıyor; iç host için kullanıcı açık bir tünel kurar.

---

## 3. Workspace dışında git ve strict'te binary yanıtlar

**Şu an:** Workspace içindeki git proxy'de çalışıyor. Workspace dışında (`/tmp`, `GOMODCACHE`) imajın kendi git'i gateway'den geçiyor. Private repoda token host'a bağlı olsa bile pack yanıtı binary ve strict'te reddediliyor. `live-git`'te KNOWN GAP.

**Sorun:** Private Go modülleri (73), `pip install git+https://...`, cargo git bağımlılıkları ve `/tmp`'ye klon çalışmıyor.

**Seçenekler:**
- **A. Git smart-HTTP yanıtını tanıyıp pack'i açarak taramak** (push yönünde `internal/unpack` ile yapılan şeyin tersi). Artısı: araçlar olduğu gibi çalışır. Eksisi: gelen pack'teki secret'lar sandbox'a redakte edilmeden ulaşır (pack içeriği yeniden yazılamaz, hash'ler bozulur); yalnızca bilinen değer taraması yapılabilir.
- **B. Git host'unu `registries` gibi bir listeye almak** (binary, bilinen değer taramasıyla akar). Artısı: kod az. Eksisi: A ile aynı sızıntı; kullanıcı host başına elle yazıyor.
- **C. Workspace dışındaki klonu da proxy'ye yönlendirmek** (shim her yerde). Artısı: tek yol, redaksiyon tam. Eksisi: klonun dosyaları için workspace dışında ikinci bir projeksiyon gerekir; `go mod download` git'i kendi dizininde, kendi bayraklarıyla çağırıyor; shim'in allowlist'inin bunları kabul edip etmediği denenmedi.
- **D. Olduğu gibi kalsın.** Agent'a "workspace içine klonla" denir; private Go modülleri için GOPROXY ya da vendor.

---

## 4. S3: binary indirme ve parça parça imzalanan yükleme

**Şu an:** `aws s3 ls`, metin indirme, yükleme ve presigned URL çalışıyor. Binary nesne indirme strict'te reddediliyor. CLI'ın `aws-chunked` çerçevesi düz gövdeye çevrilip tek imzayla gidiyor; her parçası ayrı imzalanan yükleme (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) reddediliyor.

**Sorun:** Build çıktısı, arşiv ya da imaj katmanı indiren işler (34) çalışmıyor. Parça imzası kullanan SDK'lar yükleyemiyor.

**Seçenekler:**
- **A. S3 host'larını `registries` listesine yazdırmak.** Artısı: kod yok, bugün yapılabiliyor (doğrulanmadı). Eksisi: S3 public'e dönüşebilen bir host; binary yanıtta yalnızca bilinen değer taranıyor.
- **B. Mount'lu anahtarla imzalanmış S3 GET yanıtlarını binary geçirmek.** Artısı: kullanıcı bir şey yazmıyor. Eksisi: bucket'taki tanımsız secret (yedek, dump) sandbox'a açık girer.
- **C. Parça imzalarını proxy'de yeniden hesaplamak.** Artısı: bütün SDK'lar çalışır. Eksisi: akan gövdede zincirleme imza; parça sınırları korunmalı, gövde taranırken değiştirilemez.
- **D. Olduğu gibi kalsın.** Metin ve küçük dosyalar çalışıyor; binary için kullanıcı host'ta indirir.

---

## 5. SSO ve web identity ile gelen AWS anahtarları

**Şu an:** Mount'lu anahtar ve onun altında STS'in verdiği anahtar (`AssumeRole`) AWS host'larına onaysız imzalıyor. SSO `GetRoleCredentials` ve `AssumeRoleWithWebIdentity` yanıtındaki anahtar mount'lu bir anahtarın altında verilmediği için her biri imza onayı istiyor.

**Sorun:** SSO ile çalışan ekiplerde her oturumda, anahtar yenilendikçe (saatte bir) onay çıkıyor. Gözetimsiz uzun koşu duruyor.

**Seçenekler:**
- **A. Mount'lu SSO cache'indeki token ile alınan anahtarı mount'lu saymak.** Artısı: SSO onaysız çalışır. Eksisi: zincir bir bearer token'a dayanıyor, imzaya değil; token'ı sandbox'ta kimin kullandığı ayırt edilemiyor, D4'ün "mount'lu anahtar" sınırı genişler.
- **B. Web identity için aynı şey**, token dosyası mount'luysa. Artısı ve eksisi A gibi; token'ı veren taraf (OIDC) proxy'nin göremediği bir yer.
- **C. Onayı role bağlamak:** kullanıcı bir kez "bu role ait anahtarlar" diye onaylar, yenilenen anahtar aynı role aitse sorulmaz. Artısı: onay bir kez. Eksisi: yeni bir onay türü; role ARN'ı yanıttan okunuyor, sahte bir yanıtla kandırılmaması için yalnızca AWS host'undan gelen yanıt sayılmalı.
- **D. Olduğu gibi kalsın.** Güvenli taraf; SSO kullanıcıları için sürtünme.

---

## 6. IPv6 stand-in'leri ve loopback

**Şu an:** IPv4 adresi `198.19.0.0/16` içinden stand-in alıyor; sandbox ona bağlanınca gateway gerçek adrese gidiyor. IPv6 adresi `2001:db8::/32` içinden stand-in alıyor ama sandbox'ta IPv6 düşürülüyor, bağlanılamıyor. Loopback kısmı karara bağlandı ve yapıldı (2026-12-03, yukarıdaki liste): loopback ve unspecified adresler gizlenmiyor. IPv6 kısmı açık.

**Sorun:** IPv6 stand-in'i parse ediliyor ama kullanılamıyor.

**Seçenekler:**
- **A. Loopback ve unspecified adresleri gizlememek.** Yapıldı.
- **B. IPv6 stand-in'ini IPv4'e yönlendirmek** (sandbox'a IPv6 route'u, gateway'de eşleme). Artısı: IPv6 literal'i kullanan config çalışır. Eksisi: ağ kurulumu ve firewall kuralları iki aileye çıkar; macvlan'da IPv6 Docker Desktop ile Linux arasında farklı.
- **C. IPv6 adresini IPv4 stand-in'i ile değiştirmek.** Artısı: bağlanılır. Eksisi: adres ailesi değişir, IPv6 bekleyen program (köşeli parantezli URL, `AF_INET6` bind) kırılır.
- **D. IPv6 olduğu gibi kalsın.** Parse ediliyor, bağlanılmıyor; iç ağda IPv6 literal'i nadir.

---

## 7. Modele stand-in'lerin ne olduğunu söylemek

**Şu an:** Model `198.19.x.x`, `h3fa9.redacted.test`, `e3fa9@redacted.example.com`, sahte imzalı JWT ve stand-in sertifika görüyor. Bunların gerçek değerin yerine konmuş, proxy'nin çözdüğü değerler olduğu hiçbir yerde söylenmiyor.

**Sorun:** Model adresi yanlış sanıp "düzeltebilir", kullanıcıya gerçek adres diye raporlayabilir ya da `.test` adının çözülmeyeceğini düşünüp işi bırakabilir. Marker'da ad kendini açıklıyordu (`__redacted_...__`), stand-in'de açıklamıyor.

**Seçenekler:**
- **A. Sandbox'a bir not dosyası** (`AGENTS.md` benzeri, OpenCode'un okuduğu yerde). Artısı: basit, workspace'e dokunmaz. Eksisi: agent'ın okuduğu varsayılıyor; kullanıcının kendi dosyasıyla çakışabilir.
- **B. Sistem prompt'una eklemek** (vendor face). Artısı: her istekte var. Eksisi: "LLM trafiği çevrilmez, yalnızca key değişir" kuralı bozulur; prompt cache'i etkiler.
- **C. TUI'de kullanıcıya gerçek değeri göstermeye devam etmek, modele bir şey söylememek** (bugünkü hal). Artısı: iş yok. Eksisi: yukarıdaki yanlış anlamalar.

---

## 8. Git LFS ve kullanıcının git ayarları

**Şu an:** Proxy'deki git global ve system config olmadan çalışıyor, imajda git-lfs yok. `.git/config` bir filter tanımlıyorsa git bütünüyle reddediliyor. LFS repolarında checkout pointer yazıyor, `add -A` dosyanın kendisini commit'liyor. Global `core.excludesFile` okunmuyor.

**Sorun:** LFS'in filter'ı keyfi bir komut çalıştırıyor; config'i olduğu gibi açmak agent'a proxy üzerinde komut çalıştırma yolu verir. LFS kullanan repolar sandbox'ta git kullanamıyor.

**Seçenekler:**
- **A. git-lfs'i proxy imajına koyup filter config'ini sabit vermek.** Artısı: gerçek LFS. Eksisi: imaj büyür; LFS sunucusuna proxy'den ağ erişimi; LFS içeriği redaction'dan geçmeden yazılır.
- **B. `filter=` atanmış yollara yazmayı reddetmek, gerisine izin vermek.** Artısı: güvenli, repo'nun kalanı çalışır. Eksisi: LFS dosyaları yine kullanılamaz.
- **C. redactproxy'nin kendi clean/smudge filter'ı.** Artısı: kontrol bizde, içerik redaction'dan geçer. Eksisi: en çok iş.
- Ayrı küçük konu: host'taki global ignore dosyasının içeriğini (config'i değil) salt okunur geçirmek.

---

## 9. Görseller, PDF ve binary ekler

**Şu an:** UI face binary ekleri reddediyor. Kopyala-yapıştır metin olarak geçiyor ve redakte ediliyor.

**Sorun:** Kullanıcı ekran görüntüsü ya da PDF ekleyemiyor.

**Seçenekler (birlikte uygulanabilir):**
- **A. Kullanıcının kendi eklediği ekler geçer.** Artısı: sürtünme kalkar. Eksisi: görseldeki secret modele gider; risk kullanıcıda.
- **B. PDF'i metne çevirip redakte etmek.** Artısı: metin PDF'ler güvenle geçer. Eksisi: taranmış PDF yine tutulur; PDF ayrıştırıcı proxy'de güvenilmeyen girdi işler.
- **C. OCR.** Artısı: görseldeki metin redakte edilir. Eksisi: pahalı, hatalı; yüz ve imza gibi metin olmayan veriyi yakalamaz.

---

## 10. Windows, rootless Docker ve macvlan

**Şu an:** macOS (Docker Desktop) ve Linux'ta çalışıyor. Sandbox ağı macvlan; rootless Docker macvlan desteklemiyor, Linux host'ta `macvlan` çekirdek modülü gerekiyor. Windows için karar "yalnızca WSL2, belgelenir" (D7); belge henüz yazılmadı ve WSL2'de denenmedi.

**Sorun:** Rootless Docker ve Podman kullananlar, native Windows kullananlar çalıştıramıyor.

**Seçenekler:**
- **A. WSL2'yi belgeleyip orada bir kez doğrulamak.** Artısı: en az iş. Eksisi: native Windows yok; keystore WSL içinde 0600 dosyaya düşer.
- **B. macvlan yerine agent netns'inde yönlendirici** (iptables REDIRECT, trafik bridge üzerinden proxy'ye). Artısı: rootless ve her platformda aynı bridge ağı. Eksisi: agent netns'inde NET_ADMIN isteyen bir init adımı; ağ modeli ve self-test yeniden doğrulanır.
- **C. Proxy'yi agent'ın netns'ine sidecar koymak.** Artısı: basit. Eksisi: agent ile proxy aynı ağ yığınını paylaşır, izolasyon zayıflar.
- **D. Olduğu gibi kalsın.** Docker Desktop ve rootful Linux.

---

## 11. Hazır imaj yayınlamak

**Şu an:** Kullanıcı `make images` ile proxy ve sandbox imajını kendi derliyor. Yayın için ayrı bir onay gerekiyor (D6), verilmedi.

**Sorun:** Kurulum "hızlı" değil: Go ve Docker build gerekiyor, sandbox imajı helm, gh ve AWS CLI'ı indiriyor.

**Seçenekler:**
- **A. İmajları bir registry'de yayınlamak** (imzalı, digest ile pinli). Artısı: `launch` tek komut. Eksisi: yayın ve güncelleme sorumluluğu; içindeki OpenCode ve Claude Code'un yeniden dağıtım şartları; kullanıcı derlemediği bir proxy'ye secret emanet ediyor.
- **B. Yalnızca launcher binary'sini yayınlamak, imajları ilk açılışta yerelde derletmek.** Artısı: imaj dağıtımı yok. Eksisi: ilk açılış uzun, build ağa çıkıyor.
- **C. Olduğu gibi kalsın.** Kaynak koddan kurulum.

---

## Küçük açık konular

Karar gerektiriyor ama seçenekleri dar. Hiçbiri bir senaryoyu tek başına engellemiyor.

- **Kodda ad olan tahmini değer:** uygulandı, onay bekliyor. Yalnızca anahtar adıyla ya da host biçimiyle bulunan, kelime gibi okunan ve oturum başlarken bir kaynak dosyanın kodunda da ad olarak geçen değer (`time.Local`, `string|null`) yalnızca bulunduğu yerde gizleniyor. Sandbox marker'ını başka bir yere yazarsa o andan sonra her yerde gizleniyor (`store.MatchEverywhere`, konsolda bildirimle). Bedeli: kodda ad olarak da geçen gerçek bir parola başka dosyada, git çıktısında ve yanıtta açık. Uygulanmazsa bu adlar kodda marker'a dönüyor ve derleme bozuluyor. Paranoid modda kapalı (`docs/opencode.md`, "A known value in clear"; `store.Names`).
- **Oturumda yazılan kod, git çıktısında:** dosya adı olmadığı için `git diff` içindeki `clock.local` hâlâ host adı sanılıyor, bilinen değer oluyor ve agent'ın yeni yazdığı dosyada da marker'a dönüyor (bir alarmla). A. Store'da olmayan değeri oturum sırasında da ad saymak; bedeli: ad olup olmadığına o an sandbox'taki kod karar verir. B. git çıktısında bir dosyanın satırını projeksiyonunun gösterdiği gibi göstermek; daha çok iş. C. Böyle kalsın.
- **Sandbox'ta docker** (37, 76-78, 112): daemon ve soket yok. Soketi vermek sandbox'ı host'a açar; sandbox içinde daemon privilege ister. Şu an: kapsam dışı.
- **HMAC imzası** (89): imza marker ile hesaplanıyor. SigV4'teki gibi bir yeniden imzalama kuralı yok; hangi header'ın hangi secret ile imzalandığı sağlayıcıya göre değişiyor.
- **SPDY:** reddediliyor. kubectl WebSocket'e düşüyor; eski istemciler çalışmıyor.
- **Sandbox'ta `aws eks update-kubeconfig`** (36): denenmedi. Host'ta üretilmiş kubeconfig mount edilince çalışıyor.
- **Meilisearch hex key kaçağı:** `"key":"<64 hex>"` biçimi. `complete`'te yeniden denenmedi; yakalamak false positive'i artırır.
- **Eskimiş doküman:** `docs/opencode.md` "Known limits" ve kubectl "Doesn't" maddeleri SigV4, JWT imzalama, exec plugin ve stand-in'ler için eski durumu anlatıyor.
- **Önbellek dizinlerinde dosya adı uyarısı:** `.gocache` gibi skip listesinde olmayan önbellek dizinleri launch'ta her dosya için bir uyarı basıyor (canlı denemede yüzlerce satır).
- **`.env`'de parola da olabilecek ayarlar:** gizli kalıyor. (a) Adı sır demeyen ya da yalnızca girişle ilgili bir ayarın altındaki kelimeler (`AUTH_ADMIN=sunshine`, `COOKIE_SAMESITE=strict`): ne adı ne biçimi paroladan ayırıyor; açmak ad listesi ister. (b) Altı ve daha çok basamaklı sayı (`604800`), kodda da değişiyor (D-64); açmak `internal/detect/setting.go`'da `maxNumber`. Bedeli 226 projenin env dosyalarında 16 ve 7 satır; (b) RuoYi-Vue3-FastAPI'yi açılışta durduruyor. Testlerde işaretli: `TestSettingsLeftHidden`, `TestSettingsInCode`.
- **macOS'ta iki test:** `fsproj TestRunWatches` (inotify) geçmiyor, `gitexec TestRunCancelledLeavesNoLock` kararsız. Linux'ta ikisi de geçiyor.
