# Karar bekleyen konular

Son güncelleme: 2026-12-03, `complete` dalı. Her başlıkta şunlar var: şu anki durum, sorun, seçenekler ve her seçeneğin bedeli.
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
- **Biçim koruyan stand-in:** D2 ve D3. IP, hostname, JWT, sertifika ve anahtar; parola ve token marker kalıyor (`internal/standin`).
- **Kimlik broker'ları:** D4. OAuth form alanları, `aud`'a bağlı JWT, SigV4, service account assertion'ı (`internal/egress`).
- **Akışlar:** D5. exec ve log redakte; port-forward, gRPC, `kubectl cp` yalnızca `uninspected` host'a.
- **Helm release'leri:** proxy yazma yolunda gerçek değerleri geri koyuyor, yalnızca geldiği cluster'a (`internal/egress/kubehelm.go`).
- **Loopback ve herkesin adresleri:** loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), `localhost` ve Docker'ın varsayılan bridge gateway'i (`172.17.0.1`) sır değil: tespit edilmiyor, store'a girmiyor, stand-in almıyor. Eski store'da kalmış olanı da eşleşmiyor (`store.NonSecret`). 6. başlığın A seçeneğiydi.
- **Açıkta bilinen değer:** IP ve host adı not (`NOTICE`), diğer türler alarm (`alarm.InClear`). DNS sorgusunda ve gateway'de açıkça geçen bilinen ad yine alarm: model bir stand-in'i "düzeltip" gerçek adı tahmin etmiş olabilir (kullanıcı kararı).
- **`47be686` commit mesajı:** o commit `complete`'te yok, konu bu hat için geçersiz.

---

## 1. Veritabanı wire protokolleri

**Şu an:** Postgres, MySQL, MSSQL, Mongo ve Redis, host `uninspected` ise ham tünelden geçiyor; değilse bağlantı kapatılıyor. Sandbox'taki parola marker. Kapsam dışı bırakıldı; kullanıcının notu: login ve sonuç redaksiyonu sonra.

**Sorun:** Marker parola ile doğrulama başarısız oluyor (SCRAM parolanın kendisini hiç yollamıyor). 47-57, 111 ve 120 çalışmıyor. Ham tünelde sonuçlar da redakte edilmiyor: tablodaki gerçek veri sandbox'a ve modele gidiyor.

**Seçenekler:**
- **A. Protokol başına login broker'ı.** Proxy login el sıkışmasını gerçek parola ile kendisi yapıyor, sonrası ham akıyor. Artısı: bağlantı çalışır, parola sandbox'a girmez. Eksisi: protokol başına ayrı iş (SCRAM, mysql native, TDS, Mongo, Redis AUTH); istemci TLS'i de proxy'de açılmalı; sonuçlar yine redakte değil.
- **B. A + sonuç redaksiyonu.** Satır mesajları da okunup redakte ediliyor. Artısı: gerçek veri sandbox'a girmez. Eksisi: en çok iş; binary kolonlar, büyük sonuçlar, prepared statement'lar; redakte edilmiş değerle yazılan sorgunun geri çevrilmesi ayrı bir sorun.
- **C. Sandbox'a gerçek ama dar bir DB kimliği vermek** (salt okunur test kullanıcısı). Artısı: kod yok. Eksisi: "sandbox yalnızca marker tutar" kuralı o değer için bozulur, veri yine açık gider.
- **D. Kapsam dışı kalsın.** Artısı: iş yok. Eksisi: 13 senaryo çalışmıyor; agent DB işini yalnızca HTTP arkasındaki servislerle yapabiliyor.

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

**Şu an:** Model `198.19.x.x`, `h3fa9.redacted.test`, sahte imzalı JWT ve stand-in sertifika görüyor. Bunların gerçek değerin yerine konmuş, proxy'nin çözdüğü değerler olduğu hiçbir yerde söylenmiyor.

**Sorun:** Model adresi yanlış sanıp "düzeltebilir", kullanıcıya gerçek adres diye raporlayabilir ya da `.test` adının çözülmeyeceğini düşünüp işi bırakabilir. Marker'da ad kendini açıklıyordu (`__redacted_...__`), stand-in'de açıklamıyor.

**Seçenekler:**
- **A. Sandbox'a bir not dosyası** (`AGENTS.md` benzeri, OpenCode'un okuduğu yerde). Artısı: basit, workspace'e dokunmaz. Eksisi: agent'ın okuduğu varsayılıyor; kullanıcının kendi dosyasıyla çakışabilir.
- **B. Sistem prompt'una eklemek** (vendor face). Artısı: her istekte var. Eksisi: "LLM trafiği çevrilmez, yalnızca key değişir" kuralı bozulur; prompt cache'i etkiler.
- **C. TUI'de kullanıcıya gerçek değeri göstermeye devam etmek, modele bir şey söylememek** (bugünkü hal). Artısı: iş yok. Eksisi: yukarıdaki yanlış anlamalar.

---

## 8. İç içe repoda commit kimliği

**Şu an:** Workspace içindeki klonda (kendi `.git` dizini olan alt dizin) git o repoda çalışıyor. Commit, proxy'nin açılışta workspace reposundan aldığı `user.name` / `user.email` ile atılıyor; klonun kendi yerel ayarı eziliyor (`live-git`: "Live Tester in the clone").

**Sorun:** Kullanıcı bir alt repoda başka kimlik kullanıyorsa (iş ve kişisel) commit yanlış adla atılıyor ve push ediliyor.

**Seçenekler:**
- **A. Her repo için kimliği kendi `.git/config`'inden okumak**, yoksa workspace'inkine düşmek. Artısı: host'taki davranışla aynı. Eksisi: klonun config'i ilk komutta okunuyor; agent'ın yeni klonladığı repoda kimlik yok, yine workspace'inki kullanılır.
- **B. Kimliği olmayan iç repoda commit'i reddetmek.** Artısı: yanlış kimlikle commit olmaz. Eksisi: agent'ın klonladığı her repoda commit durur.
- **C. Olduğu gibi kalsın.** Tek kimlik; belgelenir.

---

## 9. Git LFS ve kullanıcının git ayarları

**Şu an:** Proxy'deki git global ve system config olmadan çalışıyor, imajda git-lfs yok. `.git/config` bir filter tanımlıyorsa git bütünüyle reddediliyor. LFS repolarında checkout pointer yazıyor, `add -A` dosyanın kendisini commit'liyor. Global `core.excludesFile` okunmuyor.

**Sorun:** LFS'in filter'ı keyfi bir komut çalıştırıyor; config'i olduğu gibi açmak agent'a proxy üzerinde komut çalıştırma yolu verir. LFS kullanan repolar sandbox'ta git kullanamıyor.

**Seçenekler:**
- **A. git-lfs'i proxy imajına koyup filter config'ini sabit vermek.** Artısı: gerçek LFS. Eksisi: imaj büyür; LFS sunucusuna proxy'den ağ erişimi; LFS içeriği redaction'dan geçmeden yazılır.
- **B. `filter=` atanmış yollara yazmayı reddetmek, gerisine izin vermek.** Artısı: güvenli, repo'nun kalanı çalışır. Eksisi: LFS dosyaları yine kullanılamaz.
- **C. redactproxy'nin kendi clean/smudge filter'ı.** Artısı: kontrol bizde, içerik redaction'dan geçer. Eksisi: en çok iş.
- Ayrı küçük konu: host'taki global ignore dosyasının içeriğini (config'i değil) salt okunur geçirmek.

---

## 10. Görseller, PDF ve binary ekler

**Şu an:** UI face binary ekleri reddediyor. Kopyala-yapıştır metin olarak geçiyor ve redakte ediliyor.

**Sorun:** Kullanıcı ekran görüntüsü ya da PDF ekleyemiyor.

**Seçenekler (birlikte uygulanabilir):**
- **A. Kullanıcının kendi eklediği ekler geçer.** Artısı: sürtünme kalkar. Eksisi: görseldeki secret modele gider; risk kullanıcıda.
- **B. PDF'i metne çevirip redakte etmek.** Artısı: metin PDF'ler güvenle geçer. Eksisi: taranmış PDF yine tutulur; PDF ayrıştırıcı proxy'de güvenilmeyen girdi işler.
- **C. OCR.** Artısı: görseldeki metin redakte edilir. Eksisi: pahalı, hatalı; yüz ve imza gibi metin olmayan veriyi yakalamaz.

---

## 11. Windows, rootless Docker ve macvlan

**Şu an:** macOS (Docker Desktop) ve Linux'ta çalışıyor. Sandbox ağı macvlan; rootless Docker macvlan desteklemiyor, Linux host'ta `macvlan` çekirdek modülü gerekiyor. Windows için karar "yalnızca WSL2, belgelenir" (D7); belge henüz yazılmadı ve WSL2'de denenmedi.

**Sorun:** Rootless Docker ve Podman kullananlar, native Windows kullananlar çalıştıramıyor.

**Seçenekler:**
- **A. WSL2'yi belgeleyip orada bir kez doğrulamak.** Artısı: en az iş. Eksisi: native Windows yok; keystore WSL içinde 0600 dosyaya düşer.
- **B. macvlan yerine agent netns'inde yönlendirici** (iptables REDIRECT, trafik bridge üzerinden proxy'ye). Artısı: rootless ve her platformda aynı bridge ağı. Eksisi: agent netns'inde NET_ADMIN isteyen bir init adımı; ağ modeli ve self-test yeniden doğrulanır.
- **C. Proxy'yi agent'ın netns'ine sidecar koymak.** Artısı: basit. Eksisi: agent ile proxy aynı ağ yığınını paylaşır, izolasyon zayıflar.
- **D. Olduğu gibi kalsın.** Docker Desktop ve rootful Linux.

---

## 12. Hazır imaj yayınlamak

**Şu an:** Kullanıcı `make images` ile proxy ve sandbox imajını kendi derliyor. Yayın için ayrı bir onay gerekiyor (D6), verilmedi.

**Sorun:** Kurulum "hızlı" değil: Go ve Docker build gerekiyor, sandbox imajı helm, gh ve AWS CLI'ı indiriyor.

**Seçenekler:**
- **A. İmajları bir registry'de yayınlamak** (imzalı, digest ile pinli). Artısı: `launch` tek komut. Eksisi: yayın ve güncelleme sorumluluğu; içindeki OpenCode ve Claude Code'un yeniden dağıtım şartları; kullanıcı derlemediği bir proxy'ye secret emanet ediyor.
- **B. Yalnızca launcher binary'sini yayınlamak, imajları ilk açılışta yerelde derletmek.** Artısı: imaj dağıtımı yok. Eksisi: ilk açılış uzun, build ağa çıkıyor.
- **C. Olduğu gibi kalsın.** Kaynak koddan kurulum.

---

## 13. `make e2e` ve k3s imajı

**Şu an:** `make e2e` gerçek bir cluster için `rancher/k3s` imajını çekiyor ve `make images` ile `redactproxy-proxy:latest` etiketinin üzerine yazıyor. "Yalnızca Docker Official Image" kuralı yüzünden `complete`'te koşulmadı. e2e'nin bir doğrulaması C1'de değişti ve hiç koşmadı.

**Sorun:** Brief'in kabul testleri (`docs/opencode.md` §9 tablosu) bu dalda doğrulanmış değil. Canlı hedefler sahte Kubernetes API'si kullanıyor, gerçek bir API sunucusu yok.

**Seçenekler:**
- **A. k3s için tek seferlik izin vermek.** Artısı: e2e olduğu gibi koşar. Eksisi: kural bir kez esnetilir; `latest` etiketinin üzerine yazma ayrı bir konu.
- **B. e2e'yi `live-k8s`'in sahte API'sine taşımak.** Artısı: kural bozulmaz. Eksisi: gerçek API sunucusuyla hiçbir test kalmaz.
- **C. Official bir imajın üstüne Kubernetes kurmak** (k3s binary'sini checksum ile indirip). Artısı: kural harfiyen tutulur. Eksisi: aynı binary, daha dolambaçlı; build ağa çıkar.

---

## Küçük açık konular

Karar gerektiriyor ama seçenekleri dar. Hiçbiri bir senaryoyu tek başına engellemiyor.

- **Sandbox'ta docker** (37, 76-78, 112): daemon ve soket yok. Soketi vermek sandbox'ı host'a açar; sandbox içinde daemon privilege ister. Şu an: kapsam dışı.
- **HMAC imzası** (89): imza marker ile hesaplanıyor. SigV4'teki gibi bir yeniden imzalama kuralı yok; hangi header'ın hangi secret ile imzalandığı sağlayıcıya göre değişiyor.
- **SPDY:** reddediliyor. kubectl WebSocket'e düşüyor; eski istemciler çalışmıyor.
- **Sandbox'ta `aws eks update-kubeconfig`** (36): denenmedi. Host'ta üretilmiş kubeconfig mount edilince çalışıyor.
- **Meilisearch hex key kaçağı:** `"key":"<64 hex>"` biçimi. `complete`'te yeniden denenmedi; yakalamak false positive'i artırır.
- **Eskimiş doküman:** `docs/opencode.md` "Known limits" ve kubectl "Doesn't" maddeleri SigV4, JWT imzalama, exec plugin ve stand-in'ler için eski durumu anlatıyor.
- **macOS'ta iki test:** `fsproj TestRunWatches` (inotify) geçmiyor, `gitexec TestRunCancelledLeavesNoLock` kararsız. Linux'ta ikisi de geçiyor.
