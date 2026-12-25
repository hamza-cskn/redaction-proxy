# Kullanım senaryoları

Bu dosya, sandbox içindeki agent'tan günlük işte istenen şeylerin listesi. Her satır kullanıcı gözünden tek bir senaryo: agent ne yapıyor ve hangi komut ya da dosya işin içinde.
Beklenti her senaryoda aynı: iş gerçekten yapılır, agent ve LLM sağlayıcısı gerçek secret'ı görmez.
Her satırın sonunda bugünkü durum var. Yüzeyler, optimizasyonlar ve alınmış kararlar senaryolardan sonra geliyor.

## Büyük resim / Ne aşamadayız

Durum 2026-12-03'te `complete` dalı için yeniden çıkarıldı: koddan, unit testlerden ve `tools/live` altındaki canlı kontrollerden. Tek hat var: `complete` = port-sandbox + linux-sandbox'tan ve `archive/mtls-standins`'ten taşınan parçalar (git shim, sertifika/anahtar stand-in'leri, mTLS, keyword connection string'te görünür host) + yeni broker'lar ve akışlar.

[canlı test] işareti, senaryonun `tools/live/*/run.py` içinde bir kontrolü olduğunu gösteriyor. Altı hedefin hepsi 2026-12-03'te geçti (`make live-k8s`, `live-pkg`, `live-misc`, `live-git`, `live-setup`, `live-aws`; 2 KNOWN GAP). Canlı testler gerçek launcher'a, gerçek istemci araçlarına ve sahte (local fake) servislere karşı koşuyor: gerçek cluster ve gerçek bulut hesabı kullanılmıyor. İşaretsiz ✅ satırları unit testlere ve koda dayanıyor. `make e2e` bu dalda koşulmadı. 2026-12-07'de `postgres-login` dalında Postgres login'i eklendi ve yedinci hedef `make live-pg` geçti. Aynı gün Redis login'i eklendi ve sekizinci hedef `make live-redis` geçti; o gün `live-pg`, `live-redis` ve `live-misc` koşuldu. Yine aynı gün MySQL/MariaDB login'i eklendi ve dokuzuncu hedef `make live-mysql` geçti (1 KNOWN GAP: `COM_CHANGE_USER`); ardından `live-mysql`, `live-pg`, `live-redis`, `live-misc` ve `live-git` koşuldu.

**Akış:** Sandbox'ta OpenCode sunucusu çalışıyor, TUI kendi container'ında (ya da `tui -host` ile host'ta). Sandbox yalnızca marker ve stand-in tutuyor (strict). Workspace bir projeksiyon olarak veriliyor, gerçek workspace sadece proxy'de. Sandbox container'ı dışarıya yalnızca proxy üzerinden çıkıyor. DNS sorguları proxy'deki sinkhole'a gidiyor ve sentetik adres dönüyor. Tüm TCP gateway'e yönleniyor: hedef allowlist'te değilse reddediliyor, TLS ise proxy CA'sı ile açılıyor (MITM), istek ve yanıt egress'te denetleniyor. İstekteki marker, yalnızca değerin bağlı olduğu ya da kullanıcının onayladığı host'a giderken gerçek değere dönüyor. İmza isteyen kimliklerde (AWS SigV4, service account JWT'si, client sertifikası) proxy gerçek anahtarla yeniden imzalıyor. Yanıttaki secret'lar marker'a çevrilip sandbox'a veriliyor. Sandbox'taki git komutları proxy'de, gerçek repoda çalışıyor. LLM sağlayıcısına giden istekte sadece API key marker'ı gerçek key ile değişiyor; sağlayıcı sandbox'ın gördüğünü, yani marker'ları görüyor. Kullanıcı gerçek değerleri yalnızca sandbox'ın dışındaki TUI'de görüyor. Onaylar oturum sırasında launcher terminalindeki console'dan veriliyor.

**ACP (2026-12-09, `postgres-login`):** `redactproxy launch -agent claude` ile sandbox'ta Claude Code çalışıyor, host'taki editör `redactproxy acp` üzerinden ACP konuşuyor (`docs/acp.md`). Betik istemciyle ve gerçek Claude Code ile denendi; Zed ile henüz denenmedi.

**Senaryo durumu (`complete` + `postgres-login`, 120 senaryo):** 71 ✅ çalışıyor, 23 ⚠️ kısmen, 3 ⚠️ doğrulanmadı, 10 ❌ çalışmıyor, 13 ⏭️ test edilmedi. 64 satırda [canlı test] işareti var; bazılarında kontrol senaryonun yalnızca bir kısmını kapsıyor, satır hangisi olduğunu söylüyor.
⏭️ satırları aracın kendisiyle denenmedi: araç imajda yok ya da canlı kontrolü yazılmadı. Çoğunda aynı protokol curl ile deneniyor (stand-in).
Kubernetes satırları kubeconfig'in verildiğini (açılıştaki soruya evet ya da `-mount`) ve API sunucusunun `allow` listesinde olduğunu varsayıyor. HTTP satırları host'un `allow` listesinde olduğunu varsayıyor.

**Çalışan çekirdek:** HTTPS/HTTP API çağrıları (auth header, Basic, cookie), kubectl (okuma, değişiklik, `logs -f`, `exec`, Secret oluşturma), helm, AWS CLI, git (yerel ve remote), paket kurulumu ve yayını, OAuth token akışları, WebSocket, mTLS, secret içeren dosyaları okuma ve düzenleme, build ve unit test.

**En büyük boşluklar:**

1. **Veritabanı protokolleri** (47-57, 111, 120): Postgres'te (54-56, 111; `make live-pg`), Redis'te (53, 56; `make live-redis`) ve MySQL/MariaDB'de (50, 55, 56, 111; `make live-mysql`) login'i proxy yapıyor, sonrası olduğu gibi geçiyor ve sonuçlar gizlenmiyor. mssql ve mongo ham tünelden geçiyor: parola olarak marker gidiyor, doğrulama başarısız oluyor. Agent'ın kendi sorguları kapsam dışı (kullanıcı kararı).
2. **Sandbox'ta docker yok** (37, 76-78, 112).
3. **Denetlenemeyen akışlar yalnızca `uninspected` host'a** (17, 18, 94, 95): port-forward, `kubectl cp`, gRPC. O host'ta içerik redakte edilmiyor, yalnızca bilinen değer taranıyor.
4. **Araç imajda yok** (35, 40-45, 75): eksctl, gcloud, az, terraform. Protokolleri curl ile deneniyor; araç `-sandbox-dockerfile` ile ekleniyor. Projenin dosyalarının istediği diller (Go, Rust, Java, .NET, PHP, Ruby, başka Python ya da Node) açılışta kendiliğinden geliyor.
5. **Gizli iç host** (119): ProxyJump'ta iç hostname sandbox'ta stand-in olduğu için bastion onu çözemiyor.
6. **Workspace dışında git** (73): imajın kendi git'i gateway'den private repoya gidemiyor, binary yanıt strict'te reddediliyor.

---

## Kubernetes: okuma ve izleme

1. kubeconfig ile cluster'daki podları listeleme (`kubectl get pods -A`) — ✅ çalışıyor [canlı test]
2. Node'ları ve durumlarını görme (`kubectl get nodes -o wide`) — ✅ çalışıyor (adres sütunu 198.19 stand-in'i, parse ediliyor ve bağlanılıyor) [canlı test]
3. Bir podun ayrıntısına ve event'lerine bakma (`kubectl describe pod <pod>`) — ✅ çalışıyor
4. Pod loglarını okuma (`kubectl logs <pod> --tail=200`) — ✅ çalışıyor
5. Logları canlı takip etme (`kubectl logs -f deploy/<ad>`) — ✅ çalışıyor (satır satır akıyor, redakte) [canlı test]
6. Podları canlı izleme (`kubectl get pods -w`) — ✅ çalışıyor
7. Namespace'teki event'leri sıralı görme (`kubectl get events --sort-by=.lastTimestamp`) — ✅ çalışıyor
8. Kaynak kullanımına bakma (`kubectl top pods`) — ✅ çalışıyor [canlı test]
9. Context ve namespace değiştirme (`kubectl config use-context <ctx>`, `kubectl config set-context --current --namespace=<ns>`) — ⚠️ kısmen: kopya yazılabiliyor, namespace değişiyor [canlı test]; sorulan `~/.kube/config`'ten yalnızca current context geliyor, başka context için dosya `-mount` ile bütün verilmeli
10. Birden fazla cluster'ı olan kubeconfig'i görüntüleme (`kubectl config view`, `~/.kube/config`) — ⚠️ kısmen: `-mount` ile bütün dosya ✅; sorulan dosyadan yalnızca current context sandbox'a gidiyor [canlı test]

## Kubernetes: değişiklik ve erişim

11. Manifest uygulama (`kubectl apply -f k8s/`) — ✅ çalışıyor (marker'lı Secret manifest: onay sonrası gidiyor) [canlı test]
12. Uygulamadan önce farka bakma (`kubectl diff -f k8s/deployment.yaml`) — ✅ çalışıyor
13. Deployment'ı yeniden başlatma ve rollout'u bekleme (`kubectl rollout restart deploy/<ad>`, `kubectl rollout status deploy/<ad>`) — ✅ çalışıyor
14. Replica sayısını değiştirme (`kubectl scale deploy/<ad> --replicas=3`) — ✅ çalışıyor [canlı test]
15. Podun içinde komut çalıştırma (`kubectl exec <pod> -- env`) — ✅ çalışıyor (WebSocket üzerinden, çıktı metin olarak redakte) [canlı test]
16. Podda etkileşimli shell açma (`kubectl exec -it <pod> -- sh`) — ⚠️ doğrulanmadı: `-i` ile girdi ve çıktı ✅ [canlı test]; TTY ve resize yalnızca unit testte
17. Servise port-forward açıp yerelden istek atma (`kubectl port-forward svc/<ad> 8080:80`, `curl localhost:8080`) — ⚠️ kısmen: yalnızca `uninspected` host'a; denetlenen host'ta nedeniyle reddediliyor. `uninspected` yolu canlı denenmedi
18. Pod ile workspace arasında dosya kopyalama (`kubectl cp <pod>:/app/config.yaml ./config.yaml`) — ⚠️ kısmen: yalnızca `uninspected` host'tan; metin dosyası redakte, binary olduğu gibi geçiyor [canlı test]
19. Kaynak silme (`kubectl delete -f k8s/job.yaml`) — ✅ çalışıyor [canlı test]
20. Deployment'taki image'ı güncelleme (`kubectl set image deploy/<ad> app=registry.example.com/app:1.2.3`) — ✅ çalışıyor [canlı test]

## Kubernetes: secret, configmap ve helm

21. base64 secret görüntüleme (`kubectl get secret <ad> -o yaml`) — ✅ çalışıyor (değerler marker'ın base64'ü)
22. Secret'ın tek bir alanını çözme (`kubectl get secret <ad> -o jsonpath='{.data.password}' | base64 -d`) — ✅ çalışıyor (çıktı marker) [canlı test]
23. Literal değerlerden secret oluşturma (`kubectl create secret generic db --from-literal=password=...`) — ✅ çalışıyor (protobuf gövde JSON'a çevriliyor, onay sonrası gerçek değer gidiyor) [canlı test]
24. `.env` dosyasından secret oluşturma (`kubectl create secret generic app --from-env-file=.env`) — ⚠️ doğrulanmadı: 23 ile aynı yol, çalıştırılmadı
25. Private registry için pull secret oluşturma (`kubectl create secret docker-registry regcred ...`) — ✅ çalışıyor (onay sonrası; iç içe `auth` alanı da gerçek değerle gidiyor) [canlı test]
26. TLS secret'ı oluşturma (`kubectl create secret tls web --cert=tls.crt --key=tls.key`) — ✅ çalışıyor (sandbox stand-in çifti gönderiyor; sertifika ve anahtar için birer onaydan sonra cluster gerçek çifti alıyor) [canlı test]
27. ConfigMap'i okuma ve düzenleme (`kubectl get configmap <ad> -o yaml`, `kubectl edit configmap <ad>`) — ✅ çalışıyor (`kubectl create configmap` içinde marker varsa reddediliyor, `kubectl apply` deniyor [canlı test])
28. İçinde secret olan manifest dosyasını düzenleme (`k8s/secret.yaml`) — ✅ çalışıyor
29. Helm chart kurma ya da güncelleme (`helm upgrade --install <ad> ./chart -f values.yaml`) — ✅ çalışıyor (Secret'taki marker için bir onay; release kaydı cluster'da gerçek değerlerle duruyor; upgrade ve rollback dahil) [canlı test]
30. İçinde parola olan values dosyasını düzenleme (`values-prod.yaml`) — ✅ çalışıyor
31. Kurulu release'in değerlerine ve manifestine bakma (`helm get values <ad>`, `helm get manifest <ad>`) — ✅ çalışıyor (değerler marker; sandbox dışında kurulmuş release dahil) [canlı test]
32. Private helm reposu ekleme ve OCI registry'den chart çekme (`helm repo add --username ... --password ...`, `helm pull oci://registry.example.com/charts/app`) — ⏭️ test edilmedi: helm imajda var ama bu komutlar denenmedi (stand-in: repo protokolü onayla çalışıyor, chart arşivi `registries` ile geçiyor) [canlı test]

## Bulut CLI'ları ve altyapı

33. AWS kimliğini doğrulama (`aws sts get-caller-identity`, `~/.aws/credentials`) — ✅ çalışıyor (mount'lu anahtarla onaysız; proxy SigV4'ü yeniden imzalıyor) [canlı test]
34. S3'te listeleme ve dosya kopyalama (`aws s3 ls`, `aws s3 cp ./build s3://bucket/ --recursive`) — ⚠️ kısmen: listeleme, metin indirme, yükleme ve presigned URL ✅ [canlı test]; binary indirme strict'te reddediliyor, parça parça imzalanan (chunk-signed) yükleme reddediliyor, `--recursive` denenmedi
35. eksctl ile cluster oluşturma (`eksctl create cluster -f cluster.yaml`) — ⏭️ test edilmedi: eksctl imajda yok; SigV4 imzası çalışıyor (33)
36. EKS için kubeconfig alma (`aws eks update-kubeconfig --name <cluster>`) — ⚠️ kısmen: host'ta üretilmiş kubeconfig mount edilince exec plugin'in token'ı ile kubectl ✅ [canlı test]; komutun sandbox içinde çalıştırılması denenmedi
37. ECR'a login olma (`aws ecr get-login-password | docker login --username AWS --password-stdin <hesap>.dkr.ecr.<bölge>.amazonaws.com`) — ❌ çalışmıyor: sandbox'ta docker yok
38. Secrets Manager'dan değer okuma (`aws secretsmanager get-secret-value --secret-id <ad>`) — ✅ çalışıyor (değer marker; JSON secret'ın şekli korunuyor) [canlı test]
39. SSM Parameter Store'dan şifreli parametre okuma (`aws ssm get-parameter --name <ad> --with-decryption`) — ✅ çalışıyor (değer marker) [canlı test]
40. gcloud ile kimlik ve GKE kubeconfig'i (`gcloud auth activate-service-account --key-file=sa.json`, `gcloud container clusters get-credentials <cluster>`) — ⏭️ test edilmedi: gcloud imajda yok (stand-in: ✅ mount'lu service account ile jwt-bearer takası onaysız, proxy gerçek anahtarla imzalıyor; GKE exec plugin'i denenmedi) [canlı test]
41. az ile login ve AKS kubeconfig'i (`az login --service-principal ...`, `az aks get-credentials -g <rg> -n <cluster>`) — ⏭️ test edilmedi: az CLI imajda yok (stand-in: ✅ login host'u için bir onay, ARM onaysız, AKS kubeconfig'i ile kubectl bir onayla çalışıyor) [canlı test]
42. Azure Key Vault'tan secret okuma (`az keyvault secret show --vault-name <kv> --name <ad>`) — ⏭️ test edilmedi: az CLI imajda yok (stand-in: ✅ vault için bir onay, secret marker geliyor) [canlı test]
43. Terraform'u remote state ile başlatma ve plan alma (`terraform init`, `terraform plan`) — ⏭️ test edilmedi: terraform imajda yok
44. Terraform değişikliğini uygulama (`terraform apply`) — ⏭️ test edilmedi: terraform imajda yok
45. Terraform çıktılarını ve state'i okuma (`terraform output -json`, `terraform state show <kaynak>`) — ⏭️ test edilmedi: terraform imajda yok (stand-in: ✅ HTTP backend'den state okuma onayla çalışıyor, sensitive çıktı marker geliyor) [canlı test]
46. İçinde secret olan değişken dosyasını düzenleme (`terraform.tfvars`) — ✅ çalışıyor

## Veritabanları

47. PostgreSQL'e bağlanıp sorgu çalıştırma (`psql "postgresql://user:pass@host:5432/db" -c "select ..."`) — ⏭️ test edilmedi: psql imajda yok. Login'i artık proxy yapıyor (56); sonuçlar sandbox'a açık gelir, agent'ın sorgusu için önerilen yol kullanıcının kendi MCP server'ı
48. Parolayı dosyadan ya da ortam değişkeninden alan psql (`~/.pgpass`, `PGPASSWORD`) — ⏭️ test edilmedi: psql imajda yok. `~/.pgpass` parolayı host'a bağlamıyor, ilk login console'da onay ister; aynı dosyada yan yana duran `PGHOST` ve `PGPASSWORD` bağlıyor
49. PostgreSQL dump alma ve geri yükleme (`pg_dump`, `pg_restore`) — ⏭️ test edilmedi: araçlar imajda yok. Dump sandbox'a açık gelir
50. MySQL'e bağlanma (`mysql -h host -u user -p db`) — ✅ çalışıyor: istemci parolayı yollamıyor, sunucunun nonce'u ile scramble'ını yolluyor; proxy marker'ı scramble'ından tanıyıp sunucuya gerçek parolanınkini veriyor (konsolda `allow HOST:PORT` ile açılıyor, `localhost` da). `mysql` istemcisi MySQL 8.4'e (`caching_sha2_password` ve `mysql_native_password` hesabı) ve MariaDB 11.4'e bağlanıp sorgu çalıştırıyor [canlı test]. Parola host'a `.env`'deki `mysql://...@host` URL'si, `Server=...;Pwd=...` ya da yanında duran `MYSQL_HOST` ile bağlı; bağlı değilse ilk login console'da onay ister. `caching_sha2_password` sunucu her yeniden başladığında parolanın kendisini istiyor: proxy onu yalnızca TLS içinde veriyor, sertifika doğrulanmasa da (MySQL 8 varsayılanı self-signed); TLS'siz sunucuda o login reddediliyor. Başka auth yöntemleri (`sha256_password`, ed25519, PAM, MFA) ve `COM_CHANGE_USER` olmaz. Sonuçlar sandbox'a açık gelir. `mariadb` istemcisi denenmedi
51. SQL Server'a bağlanma (`sqlcmd -S host -U sa -P ... -Q "select ..."`) — ❌ çalışmıyor: ham tünel, marker parola doğrulamadan geçmiyor
52. mongodb'ye bağlanma (`mongosh "mongodb+srv://user:pass@cluster.example.com/db"`) — ❌ çalışmıyor: ham tünel, marker parola; SRV sorgusu da boş dönüyor
53. Redis'e parolayla bağlanma (`redis-cli -h host -a ... ping`) — ✅ çalışıyor: `-a` ile marker gidiyor, `AUTH` içindeki parolayı proxy gerçeğiyle değiştiriyor (konsolda `allow HOST:PORT` ile açılıyor, `localhost` da); `rediss://` ile TLS üzerinden de [canlı test]. Parola host'a `.env`'deki `redis://:...@host` URL'si ya da yanında duran `REDIS_HOST` ile bağlı; bağlı değilse ilk login console'da onay ister. TLS yoksa parola proxy ile sunucu arasında açık gidiyor (kullanıcı kararı). Sonuçlar sandbox'a açık gelir; `CONFIG GET requirepass` yanıtı bağlantıyı kapatıyor
54. TLS isteyen veritabanına bağlanma (`psql "sslmode=verify-full sslrootcert=ca.crt ..."`) — ⚠️ kısmen: Postgres'te `sslmode=verify-full` sandbox'ın trust store'u ile çalışıyor (`sslrootcert=system`; psycopg, node-postgres, pgx), sunucuya giden TLS'i proxy doğruluyor [canlı test]. Sunucunun kendi `ca.crt` dosyasıyla olmaz: istemcinin gördüğü sertifika proxy'nin. psql'in kendisi denenmedi
55. Migration çalıştırma (`dotnet ef database update`, `alembic upgrade head`, `npx prisma migrate deploy`) — ⚠️ kısmen: Postgres'te ve MySQL'de (PyMySQL ile) `alembic upgrade head` ve `downgrade base` çalışıyor [canlı test]. `dotnet ef` ve prisma denenmedi; diğer veritabanları olmaz
56. Config'deki connection string ile uygulamayı veritabanına bağlama (`appsettings.json`, `DATABASE_URL`) — ⚠️ kısmen: Postgres çalışıyor. Uygulama parolanın yerindeki marker'ı yolluyor, login'i proxy gerçek parolayla yapıyor (konsolda `allow HOST:PORT` ile açılıyor, `localhost` da); psycopg, node-postgres ve pgx bağlanıp yazıp okuyor, başka host'a giden marker onay bekliyor [canlı test]. Redis de çalışıyor: `.env`'deki `redis://` ve `rediss://` URL'leri ile redis-py, node-redis, ioredis ve go-redis bağlanıp yazıp okuyor [canlı test]. MySQL ve MariaDB de çalışıyor: `.env`'deki `mysql://`, `mysql+pymysql://` ve `mariadb://` URL'leri ve `appsettings.json`'daki `Server=...;Uid=...;Pwd=...` ile PyMySQL, mysql2 ve go-sql-driver bağlanıp yazıp okuyor, istemci TLS'li de TLS'siz de; başka sunucuya giden marker onay bekliyor [canlı test]. .NET uygulamasının kendisi denenmedi. Satırlar sandbox'a açık gelir: yalnızca geliştirme ya da test veritabanı. SQL Server, MongoDB olmaz
57. Cluster içindeki veritabanına port-forward üzerinden bağlanma (`kubectl port-forward svc/postgres 5432:5432`, `psql -h localhost`) — ❌ çalışmıyor: port-forward yalnızca `uninspected` host'a; DB parolası yine marker
58. Config dosyasındaki connection string'i düzenleme, örneğin host ya da veritabanı adını değiştirme (`appsettings.Production.json`) — ✅ çalışıyor (sunucu, veritabanı ve seçenekler görünür; her parola ayrı marker)

## Git

59. Private repoyu HTTPS ve token ile klonlama (`git clone https://github.com/org/repo.git`) — ✅ çalışıyor (workspace içine; token mount'lu `~/.git-credentials` ya da `.netrc`'den, proxy gönderiyor; workspace dışına klon ❌, KNOWN GAP) [canlı test]
60. Private repoyu SSH ile klonlama (`git clone git@github.com:org/repo.git`) — ⚠️ doğrulanmadı: SSH üzerinden fetch ve push ✅ (62); SSH ile klon denenmedi
61. Commit atıp HTTPS üzerinden push etme (`git commit`, `git push origin <branch>`) — ✅ çalışıyor (commit host'ta gerçek değerlerle; remote'ta olmayan yeni bir secret ekleyen push onay bekliyor) [canlı test]
62. SSH üzerinden push etme (`git push`, `~/.ssh/id_ed25519`) — ✅ çalışıyor (`-ssh-key` ve `-ssh-known-hosts` ile; anahtar proxy'de) [canlı test]
63. Uzak değişiklikleri çekme (`git fetch`, `git pull --rebase`) — ✅ çalışıyor (gelen dosyalar sandbox'a redakte ulaşıyor) [canlı test]
64. Private submodule'leri çekme (`git submodule update --init --recursive`) — ❌ çalışmıyor: submodule desteklenmiyor; index'te submodule varken dosyalara ya da index'e bakan komutlar (`status`, `diff`, `add`, `commit`, `pull`) reddediliyor, yalnız repoyu okuyanlar (`log`, `show`, `remote -v`, `rev-parse`, `branch`, `tag`) çalışıyor
65. Token'ı kayıtlı credential'dan alan git (`~/.git-credentials`, `git config credential.helper`) — ✅ çalışıyor (dosya açılışta soruluyor ya da mount ediliyor; credential helper çalıştırılmıyor, token'ı proxy gönderiyor) [canlı test]
66. GitHub CLI ile PR açma ve listeleme (`gh pr create`, `gh pr list`) — ⏭️ test edilmedi: gh imajda var ama kendisi denenmedi (stand-in: ✅ mount'lu `hosts.yml` token'ı ile REST çağrıları onaysız çalışıyor) [canlı test]
67. Geçmişte ve diff'te secret içeren dosyaya bakma (`git log -p -- .env`, `git diff`) — ✅ çalışıyor (çıktı redakte, dosyadakiyle aynı marker'lar) [canlı test]
68. Kendi sunucunuzdaki GitLab ya da Azure DevOps reposuyla çalışma (`git clone https://gitlab.example.com/grup/repo.git`) — ✅ çalışıyor (host `allow` içinde olmalı; remote'lar açılıştaki `.git/config`'ten) [canlı test]

## Paket yöneticileri ve container registry'leri

69. Public registry'den npm paketi kurma (`npm install`) — ✅ çalışıyor (varsayılan policy public registry'leri içeriyor)
70. Private npm registry'den token ile paket kurma (`.npmrc` içinde `_authToken`) — ✅ çalışıyor (host `allow` ve `registries` içinde olmalı)
71. npm paketi yayınlama (`npm publish`) — ✅ çalışıyor (token yalnızca kendi host'una gidiyor) [canlı test]
72. Python paketi kurma, public ve private index (`pip install -r requirements.txt`, `pip.conf` ya da `--index-url https://user:pass@...`) — ✅ çalışıyor (private index, onaysız) [canlı test]
73. Go modüllerini indirme, private modül dahil (`go mod download`, `GOPRIVATE`, `~/.netrc`) — ⚠️ kısmen: public ✅; private modül workspace dışında imajın git'iyle çekiliyor, binary yanıt strict'te reddediliyor (KNOWN GAP) [canlı test]
74. Maven ya da Gradle ile private repodan bağımlılık çekme (`~/.m2/settings.xml`, `gradle.properties`) — ✅ çalışıyor (ikisi de birer onayla; Maven `<password>` artık marker) [canlı test]
75. NuGet ile private feed'den paket geri yükleme (`dotnet restore`, `nuget.config`) — ⏭️ test edilmedi: dotnet imajda yok; `NuGet.Config` açılışta sorulan dosyalar arasında
76. Private registry'ye login olma (`docker login registry.example.com`, `~/.docker/config.json`) — ❌ çalışmıyor: sandbox'ta docker daemon ve soket yok
77. Private registry'den image çekme (`docker pull registry.example.com/app:1.2.3`) — ❌ çalışmıyor: sandbox'ta docker daemon ve soket yok
78. Image build edip private registry'ye push etme (`docker build -t ...`, `docker push ...`) — ❌ çalışmıyor: sandbox'ta docker daemon ve soket yok

## HTTP API'leri

79. https trafik başlatma (`curl https://api.example.com/health`) — ✅ çalışıyor
80. Bearer token ile API çağrısı (`curl -H "Authorization: Bearer $TOKEN" ...`) — ✅ çalışıyor (bağlı değilse bir kez console onayı) [canlı test]
81. Basic auth ile API çağrısı (`curl -u user:pass ...`) — ✅ çalışıyor (bağlı değilse bir kez console onayı) [canlı test]
82. API key'i header'da yollama (`curl -H "X-API-Key: ..." ...`) — ✅ çalışıyor (bağlı değilse bir kez console onayı)
83. API key'i query string'de yollama (`curl "https://api.example.com/v1/items?api_key=..."`) — ⚠️ kısmen: URL konumu bağlanmıyor, console onayı şart
84. Login olup dönen JWT ile sonraki istekleri atma (`POST /login`, ardından `Authorization: Bearer <jwt>`) — ⚠️ kısmen: login gövdesindeki parola onay ister; dönen JWT `aud` alanının adını verdiği host'a onaysız gidiyor
85. OAuth client credentials ile token alma (`curl -d "grant_type=client_credentials&client_id=...&client_secret=..." https://auth.example.com/oauth/token`) — ✅ çalışıyor (client secret için login host'una bir onay; çıkan token `aud` host'una onaysız, başka host'a reddediliyor) [canlı test]
86. Refresh token ile access token yenileme (`grant_type=refresh_token`) — ✅ çalışıyor (device-code login ve art arda beş yenileme onaysız; refresh token ve device code sandbox'ta marker) [canlı test]
87. JWT'nin içeriğine bakma (`cut -d. -f2 | base64 -d`) — ✅ çalışıyor (JWT stand-in'i: header gerçek, payload'da `exp` / `aud` okunuyor, imza sahte) [canlı test]
88. Webhook'a mesaj yollama (`curl -X POST https://hooks.slack.com/services/...`) — ✅ çalışıyor (URL'de host görünür, gizli path marker; host başına bir onay) [canlı test]
89. Secret ile imzalanan webhook isteğini test etme (`X-Hub-Signature-256` header'ı, HMAC) — ❌ çalışmıyor: imza marker ile hesaplanır, HMAC broker yok
90. Uygulama kodundan SDK ile dış API çağırma (`STRIPE_API_KEY`, `OPENAI_API_KEY` ile çalışan script) — ✅ çalışıyor (provider kuralı olan host'lar; diğerleri onay)

## WebSocket ve gRPC

91. wss trafik başlatma (`wscat -c wss://api.example.com/ws`) — ✅ çalışıyor (metin mesajlar iki yönde, redakte; binary mesaj yalnızca `uninspected` host'ta) [canlı test]
92. Token ile kimlik doğrulayan WebSocket bağlantısı (`wscat -c wss://... -H "Authorization: Bearer ..."`) — ✅ çalışıyor (token handshake'te gerçek değere dönüyor, bağlı değilse bir onay; mesajdaki marker geri konmuyor) [canlı test]
93. Server-sent events ile akan yanıtı okuma (`curl -N https://api.example.com/stream`) — ✅ çalışıyor (her olay kısa bir yanıt gibi bütün okunuyor ve gelir gelmez geçiyor; tek başına 8 MiB'ı aşan olayda akış kesiliyor)
94. TLS üzerinden gRPC çağrısı (`grpcurl api.example.com:443 list`) — ⚠️ kısmen: HTTP/2 var; gRPC yalnızca `uninspected` host'a, başka host'ta nedeniyle reddediliyor. Canlı denenmedi
95. Token ile gRPC çağrısı (`grpcurl -H "authorization: Bearer ..." api.example.com:443 pkg.Service/Method`) — ⚠️ kısmen: 94 gibi; metadata header kurallarıyla işleniyor. Canlı denenmedi

## Gözlemlenebilirlik

96. Grafana API'sinden dashboard okuma (`curl -H "Authorization: Bearer <token>" https://grafana.example.com/api/dashboards/uid/<uid>`) — ✅ çalışıyor (bağlı değilse bir kez console onayı)
97. Grafana'ya dashboard ya da datasource yükleme (`POST /api/dashboards/db`, `POST /api/datasources`) — ⚠️ kısmen: gövdedeki datasource parolası onay ister
98. Prometheus'ta sorgu çalıştırma (`curl "https://prometheus.example.com/api/v1/query?query=up"`) — ✅ çalışıyor
99. Loki ya da Elasticsearch'te log arama (`logcli query '{app="api"}'`, `curl -u user:pass https://es.example.com/_search`) — ✅ çalışıyor (bağlı değilse bir kez console onayı)

## Secret içeren dosyaları okuma ve düzenleme

100. `.env` dosyasını okuma ve yeni değişken ekleme (`.env`, `.env.local`) — ✅ çalışıyor (okuma [canlı test])
101. `appsettings.json` içindeki ayarları düzenleme (`appsettings.json`, `appsettings.Development.json`) — ✅ çalışıyor
102. Docker compose dosyasındaki ortam değişkenlerini düzenleme (`docker-compose.yml`) — ✅ çalışıyor
103. kubeconfig'i okuma ve düzenleme, örneğin yeni context ekleme (`~/.kube/config`) — ⚠️ kısmen: sandbox'taki kopya okunuyor ve yazılıyor [canlı test]; değişiklik host'taki dosyaya dönmüyor, sonraki açılışta kopya yeniden yazılıyor
104. Sertifika ve anahtar dosyasını inceleme (`openssl x509 -in tls.crt -noout -text`, `openssl rsa -in tls.key -check`) — ✅ çalışıyor (stand-in çifti parse ediliyor; alanlar gerçek sertifikanın değil) [canlı test]
105. Sertifika ile anahtarın eşleştiğini doğrulama (`openssl x509 -noout -modulus`, `openssl rsa -noout -modulus`) — ✅ çalışıyor (stand-in çifti birbiriyle eşleşiyor) [canlı test]
106. CI dosyasındaki secret referanslarını düzenleme (`.github/workflows/deploy.yml`, `.gitlab-ci.yml`) — ✅ çalışıyor
107. Workspace'te bir değerin nerelerde geçtiğini arama (`grep -rn "DATABASE_URL" .`) — ✅ çalışıyor

## Uygulamayı build etme, çalıştırma ve test

108. Uygulamayı workspace'te build etme (`go build ./...`, `dotnet build`, `npm run build`, `mvn package`) — ✅ çalışıyor (dili ve sürümünü açılış projenin dosyalarından bulup getiriyor; `-no-tools` kapatır)
109. Uygulamayı `.env` ile yerelde çalıştırıp istek atma (`npm run dev`, `curl localhost:3000`) — ⚠️ kısmen: çalışır; `.env` değerleri marker, Postgres, Redis ve MySQL/MariaDB `allow HOST:PORT` ile açılıyor, başka DB'ye bağlanamaz (56)
110. Unit testleri çalıştırma (`go test ./...`, `pytest`, `npm test`) — ✅ çalışıyor
111. Gerçek veritabanına ya da servise giden entegrasyon testlerini çalıştırma (`DATABASE_URL=... pytest tests/integration`) — ⚠️ kısmen: HTTP servisleri, Postgres, Redis ve MySQL/MariaDB olur; `.env`'deki `DATABASE_URL` ile psycopg ya da PyMySQL, `REDIS_URL` ile redis-py bağlanıp yazıp okuyor [canlı test]. pytest'in kendisi koşulmadı; diğer veritabanları olmaz
112. Bağımlı servisleri compose ile kaldırıp uygulamayı onlara bağlama (`docker compose up -d`) — ❌ çalışmıyor: sandbox'ta docker daemon ve soket yok
113. Uygulamanın hata çıktısını ve logunu okuyup hatayı ayıklama (içinde connection string geçen stack trace) — ✅ çalışıyor

## mTLS ve SSH

114. Client sertifikası ile HTTPS isteği (`curl --cert client.crt --key client.key --cacert ca.crt https://...`) — ✅ çalışıyor (mount'lu çift sandbox'ta stand-in; host için bir onaydan sonra proxy gerçek çifti sunuyor. Workspace'teki çift sunulmuyor) [canlı test]
115. Client sertifikası ile kimlik doğrulayan kubeconfig'le çalışma (`client-certificate-data`, `client-key-data`) — ✅ çalışıyor (kopyada stand-in çifti; gerçek sertifika yalnızca context'in sunucusuna, onaysız sunuluyor. Unit testte; canlı kontrolü yok)
116. Özel CA ile imzalanmış iç servise bağlanma (`curl --cacert ca.crt https://internal.example.com`) — ⚠️ kısmen: `-upstream-ca-file` ya da mount'lu kubeconfig'in CA'sı ile ✅ [canlı test]; `--cacert` ile workspace'teki CA dosyası doğrulanmadı (sandbox proxy CA'sını görüyor, dosya stand-in)
117. Sunucuya SSH ile bağlanıp komut çalıştırma (`ssh user@host 'systemctl status app'`) — ⚠️ kısmen: ssh-agent + `uninspected` ham tünel çalışıyor [canlı test]; içerik redakte edilmiyor
118. Sunucuya dosya kopyalama (`scp ./app user@host:/opt/app/`, `rsync -az ./dist/ user@host:/var/www/`) — ⚠️ kısmen: ssh-agent + `uninspected` ham tünel, içerik redakte edilmiyor
119. Bastion üzerinden iç sunucuya bağlanma (`ssh -J bastion user@internal`, `~/.ssh/config`) — ⚠️ kısmen: bastion çalışıyor; iç hostname sandbox'ta gizli olduğu için ProxyJump hazır config ile çalışmıyor (KNOWN GAP) [canlı test]
120. SSH tüneli açıp iç servise erişme (`ssh -L 5432:db.internal:5432 user@bastion`) — ⚠️ kısmen: tünel ham SSH'ın içinde (denenmedi); arkadaki DB parolası yine marker

---

## Modifikasyon yüzeyleri

Proxy'nin işi bozmadan gizlemesi ve yeri gelince geri koyması gereken yüzeyler.
"Geri koyma" beş yerde yapılıyor: gateway/egress istekleri (bağlı ya da onaylı host'a), LLM sağlayıcısının auth header'ı, host'taki TUI, workspace'e geri yazım, proxy'deki git.

| Yüzey | Bugün ne yapılıyor | Sınır | Senaryolar |
|---|---|---|---|
| Domain / hostname | İç adlar (`svc.cluster.local`, `internal`, `corp`...), `-declared-domains` altındaki adlar ve öğrenilen adlar gizleniyor. Stand-in `h<hex>.redacted.test`: hostname gibi parse ediliyor, sinkhole çözüyor, gateway gerçek host'a bağlanıyor. | Public adlar secret sayılmıyor. Bulut adlarının çoğu (RDS, ELB) yakalanmıyor. Açık yazılan bilinen ad reddediliyor. Stand-in'i yalnızca proxy çözüyor: başka bir sunucuya (bastion) verilince çözülmüyor. | 2, 3, 79, 116, 119 |
| IP | IPv4 stand-in'i `198.19.0.0/16`, IPv6 stand-in'i `2001:db8::/32`. IPv4 stand-in'i parse ediliyor ve bağlanınca gerçek adrese gidiyor. IP aralığının (`10.1.0.0/16`) stand-in'i aynı uzunlukta bir aralık, geniş olanı `240.0.0.0/4` ya da `4000::/3` içinden. IP literal'leri CIDR kuralıyla allowlist'e giriyor. | IPv6 stand-in'ine bağlanılamıyor (sandbox'ta IPv6 düşürülüyor). Bir adresin stand-in'i, içinde olduğu aralığın stand-in'inde değil: "bu adres bu ağda mı" sorusu sandbox'ta hayır diyor. Loopback ve unspecified adresler, `localhost`, `172.17.0.1` ve herkesin bildiği adresler (public DNS resolver'ları, dokümantasyon aralıkları, broadcast, multicast, `169.254.169.254`) sır sayılmıyor. Açık yazılan bilinen IP reddediliyor. | 2, 3, 117 |
| E-posta adresi | Stand-in `e<12 hex>@redacted.example.com` (büyük harfli adres için `E`): doğrulayıcılar adres sayıyor, posta kimseye gitmiyor. Sandbox'ın yazdığı dosyada gerçek adrese dönüyor. | Kişisel veri: isteğe gerçek adres konmuyor, istek onay sorulmadan reddediliyor (mount'lu service account'ın imzalanan assertion'ı ve cluster'ına dönen helm release'i hariç). Domain kısmına bakan kod hep aynı domain'i görüyor. `git@`, `noreply@` ve `example.com` gibi adresler sır sayılmıyor. Secret dosyasındaki (`.env`) adres ise, bunlar dahil, eskisi gibi token: görünüşü aynı, isteğe token gibi yalnızca bağlı ya da onaylı host'a doğru konuyor. | 71, 72 |
| Sunucu CA güveni | Sandbox yalnızca proxy CA'sına güveniyor. Proxy gerçek sunucuyu sistem kökleri + `-upstream-ca-file` + mount'lu kubeconfig'lerin CA'ları ile doğruluyor. | Pin'li istemci `passthrough` + `uninspected` ister, o zaman denetim yok. | 1-14, 54, 79, 116 |
| Sertifika / public key (veri olarak) | PEM sertifika, private key ve public key için birbiriyle eşleşen, parse edilen stand-in'ler: aynı türde (RSA, aynı eğri, Ed25519), anahtarlar aynı biçimde (PKCS#1, SEC 1, PKCS#8), `.env`'de ve kodda `\n` ile tek satıra yazılmış olanı da tek satırda; sertifika kendi anahtarıyla imzalı. Sandbox'ın stand-in anahtarla imzaladığını stand-in public key doğruluyor. İstek gövdesinde stand-in, onayla gerçek değere dönüyor. | Workspace'teki çift yalnızca veri: güven ve client-cert sunumu yok. Şifreli anahtar, PKCS#12, binary keystore tek marker. Stand-in'in alanları gerçek sertifikanınki değil. Gerçek anahtarın imzaladığını stand-in public key doğrulamıyor. SSH, PGP ve JWK public key'i marker. | 26, 104, 105 |
| Private key | Mount'lu dosyadaki anahtar stand-in, gerçeği proxy'de: client sertifikası sunuyor, SigV4 ve service account JWT'si imzalıyor. SSH key'leri ssh-agent üzerinden. Diğer PEM / OpenSSH / PGP blokları marker. | Şifreli SSH key kullanılamıyor. HMAC imzası yok. | 26, 40, 60, 62, 104, 114, 117-120 |
| Client sertifikası (mTLS) | kubeconfig'teki ve mount'lu dosyalardaki çift stand-in oluyor. Sandbox stand-in'i sununca proxy gerçek sertifikayı sunuyor: kubeconfig için yalnızca context'in sunucusuna, onaysız; sunucu adı vermeyen dosya için host başına onayla. | Yol ile verilen (`client-certificate:`), şifreli ya da PEM dışı sertifika marker kalıyor. Workspace'teki çift sunulmuyor. | 114, 115 |
| JWT | Stand-in: header gerçek, payload'daki secret olmayan claim'ler (`exp`, `aud`) okunuyor, imza sahte. Yanıttan gelen JWT `aud`'unun adını verdiği host'a onaysız gidiyor, başka host onay ister. Mount'lu service account anahtarıyla imzalanan assertion, sağlayıcının host'una giderken gerçek anahtarla yeniden imzalanıyor. | Yalnızca RS256 assertion. Workspace'teki anahtarla imza onay ister. | 40, 84, 85, 87 |
| OAuth form alanları | Bir host'un verdiği refresh token ve device code, aynı host'a form alanında onaysız dönüyor. | Başka alanda ya da başka host'a onay ister. Client secret ilk seferde onay ister. | 85, 86 |
| AWS SigV4 | Sandbox marker'la imzalıyor, proxy gerçek anahtarla yeniden imzalıyor: header, presigned URL, EKS token'ı. Mount'lu anahtar ve onun altında STS'in verdiği anahtar AWS host'larına onaysız. | Workspace'teki anahtar ve AWS dışı host onay ister. Parça parça imzalanan yükleme reddediliyor. SSO `GetRoleCredentials` ve `AssumeRoleWithWebIdentity` ile gelen anahtar onay ister. | 33-39 |
| base64 ve diğer kodlamalar (tespit) | Tespit öncesi 2 kata kadar çözülüyor: base64, percent, `\u` / `\x`, hex. Bilinen değerler kodlanmış halleriyle ve parça parça da eşleşiyor. Yanıttaki metnin base64'ü, içi redakte edilip yine base64 olarak veriliyor (çözülebilir kalıyor). | 3 kat ve üstü, base32/58/85, UTF-16 kaçıyor (testlerde kayıtlı). | 21, 22, 28, 41, 87 |
| base64 içinde marker (istek gövdesi) | Çözülüyor, marker değere dönüyor, aynı alfabeyle geri kodlanıyor; 2 kat iç içe de. Her zaman console onayı istiyor. | İlk istek 403 alıyor, agent tekrar denemeli. Public-surface host'larda hiç yapılmıyor. | 11, 23, 24, 25 |
| HTTP Authorization / API key header'ları | Marker şu durumlarda değere dönüyor: provider kuralı host'la eşleşiyor (github, gitlab, slack, stripe, openai...), değeri o host vermiş, bir credential dosyası bağlamış ya da kullanıcı onaylamış. Değilse 403 + onay kuyruğu. | HMAC yok. | 66, 70, 80, 82, 90, 96 |
| Basic auth (`base64(user:marker)`) | Header'da çözülüp marker değere dönüyor ve geri kodlanıyor. Dosyada (`docker auth`, npm `_auth`) `user:<marker>` biçimi korunuyor. | Bağlamsız `base64(user:parola)` yakalanmıyor. | 72, 74, 75, 81, 99 |
| Cookie | 16 karakter ve üstü `Set-Cookie` değeri `token` marker'ı oluyor, yalnızca o host'a `Cookie` header'ında geri dönüyor. | Kısa cookie açık geçiyor. | 84 |
| URL userinfo / query / path | Userinfo parolası marker oluyor ve o host'a bağlanıyor. Webhook URL'sinde scheme ve host görünür kalıyor, gizli path marker. Query ya da path'teki marker console onayı istiyor, yerine `/` korunarak konuyor. | URL konumu için bağlama yok, host başına bir onay. | 47, 72, 83, 88 |
| İstek gövdesi (JSON / form) | Marker onayla değere dönüyor. Sandbox'tan açık gelen bilinen değer marker'a çevriliyor, alarm veriliyor. | OAuth form alanları dışında gövde için bağlama yok, onay ister. | 84, 85, 97 |
| Tanımlı parolalar (declared) | Launch, workspace'te `discover`'ın bulduklarını doğrudan şifreli store'a yazıyor. `-declared-file` ve `-kube-context` ile ekleniyor. Tam eşleşmeyle her yerde, kodlanmış halleriyle de yakalanıyor. | 4-5 karakterli değerler declared değil, tam kelime olarak eşleşen parola olarak yazılıyor. 4 karakterden kısalar ve sıradan kelimeler (`admin`, `postgres`, `changeme`; liste `internal/detect/words.go`) detector'lara bırakılıyor: bulunduğu yerde gizleniyor, başka yerde açık geçiyor. | 100, 101, 113 |
| Parola tespiti (tanımsız) | Anahtar adı bağlamı (`password`, `secret`, `token`...), JSON anahtarı, XML element metni, adı ayrı bir string olan ayar (`os.Setenv("X", "…")`, `ENV["X"] = "…"`, header), aynı nesnede duran ad ve değer (`{"name": "X", "value": "…"}`, sırası fark etmiyor; JSON, YAML, Terraform, `<add key= value=>`, kod), komut seçeneği (`--password …`, `docker login -p …`), Jupyter notebook'unun hücreleri (kendi dilinde bir dosya gibi okunuyor), `ENV X …`, SQL'in `PASSWORD '…'`'i, setter, `.netrc`, `.pgpass`, PgBouncer'ın `userlist.txt`'i (ya da `pgbouncer.ini`'deki `auth_file`'ın gösterdiği dosya), gitleaks kuralları. Yanıtta `sensitive` diye işaretli JSON değerleri (Key Vault, tfstate, Secrets Manager). | Sözlüğün bilmediği değer geçiyor; adı yalnızca bir tablonun sütun başlığında duran parola da (CSV, SQL `INSERT`), programın kendi söz dizimindeki parola da (`vault login …`, `htpasswd -nb admin …`). Sır dosyası olmayan yerde, yalnızca anahtar adıyla bulunan ve yalnızca harften oluşan parola (`password: sunshine`) bulunduğu yerde gizleniyor, başka yerde açık geçiyor; `mode: paranoid` ile her yerde eşleşiyor. Kaynak dosyada (Go, JS/TS, Python, Java...) anahtar adıyla ya da host biçimiyle bulunan değer yalnızca string'de, yorumda ve etiketler arasındaki metinde sayılıyor, kod olduğu gibi kalıyor; oturum başlarken kodda ad olan bir değer (`time.Local`) yalnızca bulunduğu yerde gizleniyor (`docs/opencode.md`, "Code in a source file"). | 30, 42, 45, 46, 74, 100-102, 106 |
| Connection string, URL biçimi | Parola marker, URL'in gerisi kullanılabilir kalıyor. Go'nun MySQL sürücüsünün şemasız biçimi de öyle (`app:...@tcp(host:3306)/db`, `@unix(...)`, `@/db`); onda parola `@` ve `/` içerebiliyor. | DB protokolünde geri koyma yalnızca Postgres, Redis ve MySQL/MariaDB login'inde. Parolada `@ / # ?` varsa kaçabiliyor. | 47, 52, 56, 58 |
| Connection string, keyword biçimi (ADO.NET, ODBC, libpq, StackExchange.Redis) | Sunucu, veritabanı ve seçenekler görünür; her parola ya da key ayrı marker. | Bağlanılacak yeri söylemeyen çiftler bütün olarak tek marker. DB protokolünde geri koyma yalnızca Postgres ve MySQL/MariaDB login'inde (`Host=...;Password=...` ve `Server=...;Pwd=...` parolayı host'a bağlıyor). | 51, 56, 58, 101 |
| Kubernetes Secret (JSON ve protobuf) | `data` değeri marker'ın base64'ü, `stringData` marker. List, tablo, watch ve `last-applied-configuration` dahil. `dockerconfigjson` iki kat çözülüyor. `kubectl create secret`'ın protobuf gövdesi JSON'a çevrilip marker'lar onayla yerine konuyor. | Başka protobuf gövdesinde (ConfigMap) marker reddediliyor, `kubectl apply` deniyor. Secret içeren YAML yanıt kesiliyor (kubectl zaten JSON'a zorlanıyor). | 21-28 |
| Helm release | `helm.sh/release.v1` Secret'ı okunurken içi açılıp redakte ediliyor. Yazılırken gerçek değerler geri konuyor: yalnızca geldiği cluster'a, kendi değerleri onaysız. | Çözülemeyen marker varsa yazma reddediliyor (403). Başka yerden gelen marker gövde onayı ister. | 29, 31 |
| Kubernetes akışları | Log bütün metin olarak, `logs -f` satır satır, watch event event redakte ediliyor. `exec` / `attach` WebSocket (v5) üzerinden, metin olarak redakte. | `cp` ve `port-forward` yalnızca `uninspected` host'a. SPDY reddediliyor. | 4-6, 13, 15-18 |
| kubeconfig | Açılışta sorulan `~/.kube/config`'ten yalnızca current context, ya da `-mount` ile bütün dosya. Token marker oluyor ve context'in sunucusuna bağlanıyor. CA satırı siliniyor, client-cert çifti stand-in. Kopya sandbox'ın, yazılabiliyor. EKS exec plugin'i sandbox'ta çalışıyor. | Değişiklik host'a dönmüyor. GKE ve kubelogin plugin'leri denenmedi. JSON ya da flow-style kubeconfig sorulmuyor. | 1-14, 36, 40, 41, 103, 115 |
| Ortam değişkenleri | `-env-file` ve `-env NAME` değerleri değişken adı bağlamıyla marker oluyor. | Marker yalnızca geri koyma yolu olan yerde işe yarıyor. | 48, 80, 90, 109, 111 |
| Başka dildeki adlar | `SIFRE`, `db_şifresi`, `parolanız`, `gizli anahtar`, `Passwort`, `mot de passe`, `пароль`, `密码`... İngilizcesi nerede sayılıyorsa orada, aynı istisnalarla sayılıyor: ekleriyle, aksanlı ya da aksansız, büyük ya da küçük harfle. | Tek başına `anahtar`, `gizli`, `clave`, `chiave`, `Schlüssel` sayılmıyor: çoğu zaman başka anlamda. İtalyanca `parola` "kelime" demek, yanındaki kelimelere bakılıyor. `SIFRE_SURESI=3600` sır dosyasında gizleniyor. | 46 |
| Credential dosyaları (`.npmrc`, `.netrc`, `.docker/config.json`, `.git-credentials`, `.aws/credentials`, `gh/hosts.yml`, `settings.xml`, `pip.conf`, `NuGet.Config`, `.pgpass`) | Standart yerlerinde aranıyor, bir kez soruluyor, cevap saklanıyor. Sıkı profille scrub ediliyor. İçindeki değer kendi host'una bağlanıyor, host `allow`'a ekleniyor. | `.pgpass` için geri koyma yolu yok. Dosyanın adını vermediği host'lar (AWS uçları) elle `allow` ister. | 33, 48, 65, 70, 73, 76 |
| SSH | Key proxy'deki ssh-agent'ta, sandbox yalnızca imzalatabiliyor. Host `allow` içinde `:22` ile ve `uninspected` içinde olmalı. Host key'leri `-ssh-known-hosts` kopyasından. Git'in SSH remote'ları proxy'den, `uninspected` gerekmeden. | Ham tünel: içerik denetlenmiyor, redakte edilmiyor. `uninspected` o host'un HTTPS'ini de kapsıyor. | 60, 62, 117-120 |
| Git | Sandbox'taki `.git` boş. Kullanıcının reposuyla ilgili git komutları proxy'de gerçek repoda çalışıyor, çıktı redakte. Remote'lar açılıştaki `.git/config`'ten sabitleniyor. Push öncesi eklenen satırlar taranıyor, yeni secret onay bekliyor. Workspace içindeki klon kendi reposu olarak çalışıyor. | `remote add` / `set-url`, içerik araması (`git grep`, `log -S`), submodule, LFS, hook, `-c` yok. `.git`'i kendi okuyan araçlar (libgit2, go-git) repo bulamıyor. O repoyla ilgisi olmayan komutu imajın git'i çalıştırıyor, gateway'den geçiyor. | 59-68, 73 |
| Workspace dosyaları | Her dosya ve dosya adı redakte edilip projeksiyona konuyor. Agent'ın yazdığı satırlar gerçek dosyaya birleştiriliyor. | Marker yalnızca o değeri zaten tutan dosyada değere dönüyor. Arşivler projeksiyonda yok; tek istisna, SHA-256'sı Gradle'ın yayımladıklarından biri olan `gradle-wrapper.jar`. | 28, 30, 46, 58, 100-107 |
| WebSocket / HTTP/2 / gRPC | WebSocket metin mesajları iki yönde redakte ediliyor; handshake header'ındaki marker geri konuyor. HTTP/2 iki tarafta. | Mesajdaki marker geri konmuyor. Binary mesaj ve gRPC yalnızca `uninspected` host'a (bilinen değer taranıyor). | 91, 92, 94, 95 |
| Binary ve arşiv yanıtları | Strict'te reddediliyor. Registry host'larında bilinen değer taramasıyla akıyor; izinli bir host'un herkese verdiği dosya da öyle (girişsiz düz GET, HTTPS, herkese açık adres; 64 MB'a kadar arşiv açılıp aranıyor). | İç içe arşiv, xz / zstd taranmıyor. S3'ten binary indirme ve workspace dışındaki git'in pack yanıtı da bu kurala takılıyor. | 34, 69-75, 108 |

## Optimizasyonlar

### Agent önerisi

Çekirdeğin ötesinde, agent'ın işini kolaylaştıran şeyler.

- `kubectl get secrets` çıktısı yapısını koruyor: `data` değeri marker'ın base64'ü, `base64 -d` marker veriyor, namespace ve username gibi düz alanlar görünür kalıyor. **Yapılıyor** (`internal/egress/kube.go`).
- Seçili bir secret'ın gerçek değerini agent'a açma. **Kısmen:** yalnızca console'da `fp N` (ya da `fp MARKER`, stand-in'in kendisiyle de) ile, kalıcı olarak ve değer bazında. `.env`'den bulunan değerde de çalışıyor; `-declared-file` içindeki değer ve vendor anahtarı reddediliyor. Secret ya da namespace bazında bir kural yok.
- Aynı değer her yerde aynı marker, tipi adında yazıyor (`__redacted_password_...__`). Agent değerleri karşılaştırabiliyor ve arayabiliyor. Bir URL'de kaçışlı yazılmış parola da (`postgres://app:Zq7%2FkP2m@…`) `.env`'dekiyle aynı marker; geri konurken URL'de kaçışlarıyla, başka yerde onlarsız yazılıyor. **Yapılıyor** (`internal/marker`, `internal/detect/escapes.go`).
- Hedefiyle birlikte gelen credential onay istemeden çalışıyor (URL userinfo, `.netrc`, `.npmrc`, docker config, `.git-credentials`, kubeconfig, yanıttan gelen token ve cookie, `aud`'u host'u gösteren JWT, mount'lu AWS anahtarı, provider kuralı). **Yapılıyor** (`internal/fsproj/bindings.go`, `internal/egress/rules.go`).
- Reddedilen istek nedenini söylüyor: `redaction proxy: <kural>`, 403 / 421 / 501 / 502. Değer adı vermiyor. `kubectl create configmap` reddinde ne yapılacağını da söylüyor. **Yapılıyor.**
- Değerin şekli korunuyor: URL'de yalnızca parola marker, `user:<marker>` base64'ü, Secret'ta marker'ın base64'ü, webhook URL'sinde host, keyword connection string'te sunucu ve veritabanı. **Yapılıyor.**
- Biçim koruyan stand-in. **Yapılıyor:** IP, hostname, e-posta adresi, JWT, sertifika ve anahtar için (`internal/standin`). Parola ve token marker kalıyor (karar); Laravel'in `APP_KEY`'i aynı uzunlukta stand-in.
- An application's own key (`JWT_SECRET`, `secret_key_base`) has a stand-in of the same length and kinds of characters, which begins with `facade` (decided 2026-12-25). **Done** (`internal/standin/key.go`).
- Modele `198.19.x.x` ve `.redacted.test` değerlerinin ne olduğunu söyleme. **Yapılmıyor.**
- kubectl JSON'a zorlanıyor (protobuf `Accept`'ten çıkarılıyor), böylece her yanıt redakte edilebiliyor. **Yapılıyor** (`internal/egress/request.go`).
- Akan yanıtlar: SSE, `kubectl get -w`, `kubectl logs -f`, exec ve WebSocket metni akıyor. 8 MiB'ı aşan yanıt parça parça geçiyor ve kısası kadar özenle okunuyor: JSON öğe öğe, diğer metin önündeki 16 KiB ile. **Yapılıyor** (`internal/egress/events.go`, `longjson.go`, `internal/detect/stream.go`).
- Git geçmişini ve diff'i görme, commit, fetch, pull, push, clone. **Yapılıyor** (`internal/gitexec`).
- `git@host:` adreslerinin HTTPS'e çevrilmesi. **Doğrulanmadı:** yalnızca workspace dışındaki git'i ilgilendiriyor; workspace içinde remote'a proxy kendi bağlanıyor.
- Bağımlılık dizinleri (`node_modules`, `.venv`...) taranmıyor ve projeksiyona girmiyor, açılış hızlı. **Yapılıyor.** Bedeli: agent bağımlılıkları sandbox'ta bir kez kendi kuruyor; sonraki açılışlarda duruyorlar.
- Bayraksız açılış: store anahtarı kendiliğinden, varsayılan policy, credential dosyaları bir kez sorulup hatırlanıyor, ayarlar proje başına saklanıyor. **Yapılıyor** [canlı test: `live-setup`].
- Her açılışta self-test araç başına CA güvenini raporluyor (`tls-<araç>`). **Yapılıyor** (`internal/selftest`).

### Normal dışı bilgi aktarımı

Olağan dışı kodlamalar ve sızdırma biçimindeki veri.

- İç içe base64 tespiti. **Kısmen:** 2 kata kadar (`internal/detect/decode.go`). 3 ve 4 kat kayıtlı kaçak.
- Diğer kodlamalar. **Kısmen:** percent, `\u` / `\x`, hex ve satır kırılmış base64 (YAML içindeki anahtarlar) çözülüyor. base32/58/85, uuencode, HTML entity, quoted-printable, sıkıştırılıp base64'lenmiş veri çözülmüyor (`behavior_encoding_test.go`). UTF-16, UTF-32 ve Windows-1254 yalnızca workspace'teki dosyalarda okunuyor (`internal/fsproj/encoding.go`), yanıtlarda ve başka bir metnin içinde değil.
- Bilinen değerin kodlanmış ve parçalanmış halleri: base64'ün 3 kayması, URL ve JSON kaçışları, sabit uzunlukta parçalar. **Yapılıyor** (`internal/detect/known.go`). Düz metin olan parça (bir URL'nin host'u, bir cümlenin kelimeleri) bilinen değer sayılmıyor; rastgele sırrın parçaları sayılıyor. Bir JWT'nin ya da yapılı belgenin parçası ilgisiz base64'ün içinde artık değiştirilmiyor.
- ROT13, ters çevrilmiş ya da bölünmüş string. **Yapılmıyor.**
- İstek gövdesinde base64 içindeki marker'ı geri koyma. **Yapılıyor**, her zaman onayla, 2 kata kadar.
- Kubernetes Secret'ta iki kat base64 (`dockerconfigjson`). **Yapılıyor.**
- DNS adı içinde değer taşıma. **Yapılıyor:** NXDOMAIN + alarm. Hiçbir sorgu dışarı iletilmiyor (`internal/sinkhole`).
- Sandbox'tan açık gelen bilinen değer. **Yapılıyor:** marker'a çevriliyor + alarm (IP ve hostname için alarm değil notice). Binary gövdede ya da header adında ise istek reddediliyor.
- Path / query içinde percent-encoded değer, header adı, özel HTTP metodu. **Kısmen:** kayıtlı kaçaklar var (`behavior_audit_request_test.go`).
- Public'e dönüşebilen host'lar (github, slack, pastebin, s3...): marker yalnızca auth header'da çözülüyor. Webhook path'i onayla çözülüyor (88). **Yapılıyor** (`internal/gateway/policy.go`).
- `git push` içeriği: push'un eklediği satırlar taranıyor, remote'ta olmayan secret onay bekliyor, marker içeren commit hiç gitmiyor. **Kısmen:** git'in binary saydığı dosyalar taranmıyor. Workspace dışındaki git'in pack'i açılıp taranıyor; repo içindeki gzip dosyası ve thin-pack delta kaçıyor.
- Arşiv ve binary. **Kısmen:** strict'te reddediliyor. Registry'lerde bayt taraması var, izinli host'un herkese verdiği dosyada da (`egress.publicFile`). PyPI, Go, RubyGems, crates.io ve Maven Central'ın yayımlanmış dosyaları bilinen değer içerse de olduğu gibi geçiyor (`egress.published`): kurulum hash'lerini doğruluyor, içerik herkese açık. İç içe arşiv, xz / bzip2 / zstd / 7z taranmıyor.
- Üst üste ya da bilinmeyen `Content-Encoding`. **Yapılıyor:** reddediliyor.
- İmzayı tahmin edilen secret ile atma. **Yapılıyor:** marker'la atılmamış SigV4 imzası yeniden imzalanmıyor, istek gitmiyor [canlı test].
- HTTP / TLS olmayan ham TCP. **Yapılıyor:** host `uninspected` değilse kapatılıyor. UDP, ICMP ve IPv6 düşürülüyor.

## Topolojik / sistemsel kararlar

Alınmış ve kodda duran kararlar.

| Karar | Kanıt |
|---|---|
| Sandbox dışarıya yalnızca proxy üzerinden çıkıyor. | macvlan internal ağ, `routes` yardımcısı, tüm TCP'nin gateway'e yönlenmesi, `ip_forward=0`. Her açılışta self-test doğruluyor. |
| Sandbox'ta privilege yok. | `cap_drop: ALL`, `no-new-privileges`, root olmayan uid. Route ayarı ayrı, tek seferlik bir container'da. |
| Proxy kurulumdan sonra yetkilerini bırakıyor. | `deploy/proxy-entrypoint.sh`: `setpriv` ile capability'siz kullanıcıya geçiş. |
| Sandbox'taki kütüphanelere proxy CA'sı tanıtılıyor. Gerçek sunucuyu yalnızca proxy doğruluyor. | Sistem deposu, Java deposu, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE` ve benzerleri (`internal/launch/sandbox.go`). |
| DNS dışarı çıkmıyor, adlar sentetik adreslere eşleniyor. | `internal/sinkhole`, salt okunur `resolv.conf`. |
| Varsayılan allowlist: public paket registry'leri. Anthropic host'larına gateway'den gidilmiyor. | `deploy/default-policy.json`, `internal/gateway/policy.go`. |
| Loopback, link-local (metadata), proxy'nin kendi adresleri ve Docker host'u hiçbir policy ile aranmıyor. Kullanıcının bilgisayarındaki veritabanı ayrı yoldan: yalnızca açılan port, yalnızca o veritabanının protokolü. | `gateway.go`, `databases.go`. |
| Sandbox yalnızca marker ve stand-in tutuyor (strict). Ondan açık gelen bilinen değer sızıntı sayılıyor. | `internal/app`. |
| LLM sağlayıcısına giden trafik çevrilmiyor, yalnızca key marker'ı değişiyor. | `internal/vendor`. `internal/llm` kaldırıldı (`6bbe0f4`). |
| Gerçek workspace sandbox'a mount edilmiyor. Sandbox'taki `.git` boş; git proxy'de çalışıyor. | `compose.go`, `internal/fsproj`, `internal/gitexec`. |
| **D1.** Git remote'ları açılışta `.git/config`'ten sabitleniyor. `remote add` / `set-url` reddediliyor. Push taranıyor, yeni secret onay bekliyor. | `docs/git.md`, `live-git`. |
| **D2.** Stand-in yalnızca programın parse ettiği tiplere: IP (`198.19.0.0/16`, `2001:db8::/32`), hostname (`h<hex>.redacted.test`), JWT (claim'ler görünür), sertifika ve anahtar. Parola ve token marker kalıyor; tek istisna Laravel'in uygulama anahtarı (`base64:` + 32 ya da 16 bayt): aynı uzunlukta başka bir anahtar, yoksa Laravel şifreleyemiyor. | `internal/standin`, `live-k8s`, `live-misc`, `tools/live-projects`. |
| **D3.** Workspace'teki sertifika ve anahtar yalnızca veri olarak stand-in: güven yok, client sertifikası olarak sunulmuyor. Sunum ve upstream CA güveni yalnızca mount'lu dosyalardan. | `internal/launch/standin_test.go`, `internal/fsproj/standin_test.go`. |
| **D4.** Broker'lar dar kurallarla onaysız: OAuth form alanı değeri veren host'a; verilen JWT tam olarak `aud` host'una; SigV4 ve assertion JWT'si yalnızca mount'lu anahtarla ve sağlayıcının host'larına; mount'lu anahtar altında STS'in verdiği anahtar mount'lu sayılıyor; mount'lu olma durumu her açılışta yeniden hesaplanıyor. Gerisi onay. | `oauth_test.go`, `audience_test.go`, `sigv4_test.go`, `jwtsign_test.go`, `live-aws`, `live-misc`. |
| **D5.** Denetlenemeyen akışlar (port-forward, gRPC, `kubectl cp`) yalnızca `uninspected` host'a. exec ve log her zaman metin olarak redakte. | `internal/egress/upgrade.go`, `ws_test.go`, `h2_test.go`. |
| **D6.** Kurulum: store anahtarı keychain'de (macOS), secret service'te (Linux) ya da 0600 dosyada. Credential dosyaları bir kez soruluyor, cevap saklanıyor. İmajlar ayrı bir onay olmadan yayınlanmıyor. | `internal/launch/keystore.go`, `autodetect.go`, `live-setup`. |
| **D7.** Platform: macOS ve Linux doğrulanıyor. Windows yalnızca WSL2 üzerinden, belgelenecek. | `docs/network.md`. WSL2 belgesi henüz yok. |
| **Helm.** Proxy, `helm.sh/release.v1` içindeki gerçek değerleri yazma yolunda geri koyuyor: yalnızca geldiği cluster'a, `helm upgrade`'in zaten istediği onaydan sonra. Çözülemeyen marker geçmişi bozmak yerine yazmayı reddediyor. | `internal/egress/kubehelm.go`, `live-k8s`. |
| Marker yalnızca bağlı ya da onaylı host'a çözülüyor. Kişisel veri hiç çözülmüyor (helm release'in kendi cluster'ına dönen kaydı hariç). | `internal/egress/rules.go`, `internal/marker`. |
| Bağlı olmayan geri koyma console onayı istiyor. base64 içindeki geri koyma her zaman. | `TestKubeBase64MarkerNeedsApprovalNotBinding`. |
| Taranamayan şey strict'te reddediliyor: binary, arşiv (herkesin aldığı dosya hariç), bilinmeyen encoding, SPDY, YAML Secret. | `internal/egress/response.go`, `publicfile.go`, `kube.go`, `upgrade.go`. |
| Ham TCP ve passthrough TLS yalnızca host bazında açık izinle (`uninspected`). | `gateway.go`. |
| Oturum kendiliğinden donmuyor. Alarm veriliyor, iş sürüyor. | `internal/alarm`. |
| Veritabanında yalnızca sandbox'taki uygulamanın login'i yapılıyor: Postgres, Redis, MySQL/MariaDB. Sorgular ve sonuçlar denetlenmiyor; agent'ın kendi sorguları kapsam dışı. | Kullanıcı kararı, 2026-12-07. `internal/postgres`, `internal/redis`, `internal/mysql`. |
| MySQL'de `caching_sha2_password` parolanın kendisini istediğinde proxy onu TLS içinde veriyor, sertifika doğrulanmasa da; TLS yoksa vermiyor. | Kullanıcı kararı, 2026-12-08. `internal/mysql` `clearTextAllowed`. |
| Düz kelime parola: sır dosyası dışında, anahtar adıyla bulunan ve yalnızca harften oluşan parola normal modda yalnızca bulunduğu yerde gizleniyor, başka yerde eşleşmiyor. `mode: paranoid` ile eskisi gibi her yerde eşleşiyor. Sır dosyasından (`.env`) gelen kelime ve declared değer iki modda da her yerde eşleşiyor, ama yalnızca paranoid modun bulduğu kelime, sayı ve kısa değer durduğu yerde gizleniyor (2026-12-25), ve `.env`'deki kelime bir dilin kendi kelimesiyse ya da kodda ad olarak geçiyorsa yalnızca bulunduğu yerde gizleniyor (2026-12-25), paranoid modda projede kesin olarak ad olan (paket, host, dosya adı, nesne anahtarı) kelime de öyle; daha güçlü kanıt hangi sırayla gelirse gelsin kazanıyor. | Kullanıcı kararı, 2026-12-09. `internal/detect/words.go` `plainWord`, `store.Origin.Unmatched`. |
| Redis parolası TLS'siz bağlantıda da açık gidiyor (bağlı ya da onaylı host'a): iç Redis sunucularında çoğunlukla TLS yok. Postgres'te kural değişmedi. | Kullanıcı kararı, 2026-12-07. `internal/redis`. |
| Yalnızca Docker Official Image'lar çekiliyor. helm, gh ve AWS CLI resmi checksum'larıyla sandbox imajına pinleniyor. | `deploy/opencode.Dockerfile`. |
| Log'larda değer ve açık ad yok (hash'li host, marker ID). | `gateway.go`, `request.go`; `live-aws` proxy log'unu kontrol ediyor. |
| Güvenilmeyen içerik (pack, gzip, zip) ayrı bir alt süreçte açılıyor. | `internal/unpack`. |

## Diğer

- **discover:** `redactproxy discover -workspace . [-kube-context X] [-out dosya]` dotenv dosyalarını, direnv'in `.envrc`'sini, `appsettings*.json` içindeki connection string'leri ve verilen context'teki Kubernetes Secret'larını buluyor. Değeri yazdırmıyor. **launch'a bağlı:** launch workspace kısmını kendisi yapıp doğrudan şifreli store'a yazıyor, `-kube-context` ile Kubernetes kısmını da. Diske açık dosya yazılmıyor. `discover` yalnızca ne bulunacağına bakmak için.
- **declared-file:** JSON dizisi, en çok 1024 değer. Tam eşleşme, büyük-küçük harf duyarlı. Hâlâ veriliyor; artık şart değil.
- **Console ve onaylar:** launcher ön planda console olarak kalıyor. Komutlar: `list`, `approve N`, `deny N`, `show N`, `fp N`, `allow HOST[:PORT]`, `resume`. Alarm satırı değeri hiç içermiyor; türünü, ilk nerede bulunduğunu ve ne yapıldığını söylüyor, numarası var. Aynı olay bir kez basılıyor, sonrası sayılıyor. `show N` değeri yalnızca istenince gösteriyor. Engellenen host adıyla ve gerçek sebebiyle bir satır; `allow` çalışan proxy'ye uyguluyor ve `launch.json`'da hatırlanıyor (policy dosyasına yazılmıyor). Her yeni onay isteği (DB login ve git push dahil) konsola numaralı bir soru olarak düşüyor: hangi secret (projedeki adı ve dosyası, değeri asla), nereye, oraya ait olduğu biliniyor mu, `deny N` ve `approve N` ne yapar. Adı ya da dosyayı sandbox yazmış olabiliyorsa soruda geçmiyor. Onay (marker, host, konum) üçlüsüne veriliyor ve store'da kalıyor; `deny N` sandbox kapanana kadar geçerli, tekrar sorulmuyor, sayılıyor. Son söz geçerli: onay `deny N` ile, ret `approve N` ile geri alınıyor, `list` ikisini de gösteriyor. Numarasız `approve`, `yes`, `y` ya da Enter hiçbir şeye karar vermiyor, ne yazılacağını söylüyor. İmza onayı neye izin verdiğini söylüyor. Engellenen istek beklemiyor, 403 alıyor. Her alarm ve bekleyen her onay masaüstü bildirimi de gönderiyor (Linux `notify-send`, macOS `osascript`).
- **Launch sırası:** kayıtlı ayarlar → credential dosyası sorusu → store anahtarı → scrub (sağlayıcı key'leri, discover değerleri, mount'lu dosyalar, env) → projenin dilleri ve araçları → CA ile sandbox imaj katmanı (`-sandbox-dockerfile` dahil) → container'lar → route'lar → self-test → console. Herhangi bir hata her şeyi kapatıyor.
- **Sandbox baz imajı:** OpenCode, Claude Code, Node, kubectl, python, build-essential, git, openssh-client, ripgrep, curl, jq; helm, gh ve AWS CLI v2 pinli. docker, terraform, az, gcloud ve eksctl yok: `-sandbox-dockerfile` ya da `-sandbox-base`. Projenin istediği diller üstüne geliyor (`redactproxy-tools` imajları).
- **Testler:** `make test-linux` geçiyor. Altı `make live-*` hedefi geçiyor, 2 KNOWN GAP ile (119 ve workspace dışı git). `make e2e` koşulmadı: official olmayan `rancher/k3s` imajını çekiyor ve `redactproxy-proxy:latest` etiketinin üzerine yazıyor. macOS'ta `fsproj TestRunWatches` (inotify) geçmiyor, `gitexec TestRunCancelledLeavesNoLock` kararsız. Bilinen kaçaklar testlerde `testkit.Check` ile kayıtlı duruyor.
- **Kullanılmayan kod:** `internal/llm` ve `scrub` alt komutu kaldırıldı (`6bbe0f4`). Alarm'ın freeze yolu duruyor, varsayılanı kapalı.
- **Eskimiş doküman:** `docs/opencode.md` "Known limits" hâlâ "AWS SigV4 ve JWT imzalama yok", kubectl bölümü "exec plugin yok", "markers are not format-preserving" diyor. Kod ve canlı testler tersini gösteriyor.

## Canlı test bulguları (2026-11-27 bulgularının bugünkü durumu)

2026-11-27 bulguları scratchpad'deki elle koşulan denemelerdendi. Kontroller artık repoda (`tools/live`), her koşuda sahte secret'ları kendisi üretiyor.

**Kapananlar:**

- Maven `settings.xml` içindeki `<password>` sızıntısı (74): XML element metni artık redakte ediliyor (unit test). Canlı testte parola ayrıca declared veriliyor, yani canlı test bu düzeltmeyi tek başına kanıtlamıyor.
- Tarafsız JSON anahtarı altındaki secret (42, 45): Key Vault `value`, tfstate sensitive çıktıları ve Secrets Manager `SecretString` marker geliyor [canlı test].
- Base64 kubeconfig içindeki token (41): base64 kalıyor, içindeki token marker, kubectl çözüp kullanıyor [canlı test]. Flow-style YAML ayrıca unit testte.
- `kubectl create secret` protobuf gövdesi (23, 25) ve pull secret'taki iç içe `auth` [canlı test].
- Webhook URL'sinin host dahil tek marker olması ve 404 (88) [canlı test].
- Öğrenilmiş JWT parçasının ilgisiz base64'ü bozması (41): unit testte.
- Yalnızca rakamdan oluşan GUID'in kart marker'ı olması (41): unit testte.
- Helm release'in tek marker olması (29, 31) [canlı test].
- İlk listede "çalışmıyor" olan başlıklar: `logs -f`, exec, WebSocket, HTTP/2, AWS SigV4, service account JWT'si, OAuth yenileme, git, sertifika stand-in'leri, mTLS.

**Açık kalanlar:**

- ProxyJump'ta gizli iç host (119): KNOWN GAP [canlı test].
- Workspace dışında imajın git'i ile private repo (73): binary yanıt strict'te reddediliyor, KNOWN GAP [canlı test].
- Aynı registry için ikinci pull secret'ın engellenmesi (25): yeniden denenmedi, canlı kontrolü yok.
- `kubectl create secret --from-env-file` (24): hâlâ denenmedi.

**Yeni gözlemler:**

- Workspace içindeki klonda atılan commit workspace'in kimliğiyle atılıyor; klonun kendi `user.name` ayarı eziliyor.
- `kubectl create secret tls` iki ayrı onay istiyor (sertifika ve anahtar).
- Azure Key Vault token'ının `aud`'u `vault.azure.net`, belirli bir vault'u göstermiyor: her vault için bir onay.

**Test koşulları:** yalnızca official Docker imajları; kubectl, helm ve AWS CLI `redactproxy-opencode-base:2.2.7` imajından kopyalanıyor. az, terraform, gcloud ve gh yerine curl kullanılıyor. Çalışma zamanında internete çıkılmıyor.

## Açık konular

Senaryoları engelleyen boşluklar. Burada karar verilmiyor, sadece durum yazıyor. Ayrıntı ve seçenekler `docs/open-decisions.md` içinde, aynı sırayla.

- Veritabanı kimlik doğrulaması: 47-57, 111, 120. Postgres (54-56, 111), Redis (53, 56) ve MySQL/MariaDB (50, 55, 56, 111) login'i yapıldı; diğer veritabanları ve sonuç redaksiyonu sonraya bırakıldı.
- Gizli iç host ve ProxyJump: 119.
- Workspace dışında git ve strict'te binary yanıtlar: 73, 34 (S3 binary indirme).
- S3 parça parça imzalanan yükleme: 34.
- SSO `GetRoleCredentials` ve `AssumeRoleWithWebIdentity`: 33-39'un SSO'lu hali, her açılışta onay.
- IPv6 stand-in'lerine bağlanılamıyor: 2.
- Modele stand-in'lerin ne olduğu söylenmiyor.
- İç içe repoda commit kimliği: 59, 61.
- Sandbox'ta docker: 37, 76-78, 112.
- HMAC imzası: 89.
- İmajda olmayan araçlar ve denenmemiş komutlar: 16, 24, 32, 35, 40-45, 60, 66, 75.
- Windows, rootless Docker, macvlan; hazır imaj yayını; `make e2e`'nin k3s imajı.
