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
- **Biçim koruyan stand-in:** D2 ve D3. IP, hostname, JWT, sertifika ve anahtar; parola ve token marker kalıyor (`internal/standin`). Laravel'in `APP_KEY`'i de stand-in (2026-12-18): `base64:` ve gerçeğiyle aynı uzunlukta (32 ya da 16 bayt) başka bir anahtar; marker'la Laravel anahtar uzunluğu hatası veriyordu.
- **Kimlik broker'ları:** D4. OAuth form alanları, `aud`'a bağlı JWT, SigV4, service account assertion'ı (`internal/egress`).
- **Akışlar:** D5. exec ve log redakte; port-forward, gRPC, `kubectl cp` yalnızca `uninspected` host'a.
- **Helm release'leri:** proxy yazma yolunda gerçek değerleri geri koyuyor, yalnızca geldiği cluster'a (`internal/egress/kubehelm.go`).
- **Loopback ve herkesin adresleri:** loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), `localhost` ve Docker'ın varsayılan bridge gateway'i (`172.17.0.1`) sır değil: tespit edilmiyor, store'a girmiyor, stand-in almıyor. Eski store'da kalmış olanı da eşleşmiyor (`store.NonSecret`). 6. başlığın A seçeneğiydi. Herkesin bildiği adresler de öyle (2026-12-18): Google, Cloudflare, Quad9 ve OpenDNS resolver'ları, dokümantasyon aralıkları (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), broadcast, multicast ve metadata adresi `169.254.169.254` (gateway ona yine bağlanmıyor). Private aralıklar sır kalıyor.
- **Açıkta bilinen değer:** IP ve host adı not (`NOTICE`), diğer türler alarm (`alarm.InClear`). DNS sorgusunda ve gateway'de açıkça geçen bilinen ad yine alarm: model bir stand-in'i "düzeltip" gerçek adı tahmin etmiş olabilir (kullanıcı kararı).
- **İç içe repoda commit kimliği:** commit o reponun kendi `.git/config`'indeki `user.name` / `user.email` ile, yoksa host'unkiyle atılıyor (`76fd0ef`, `docs/git.md`).
- **`make e2e` ve k3s imajı:** `rancher/k3s:v1.37.2-k3s1` için tek seferlik izinle koşuldu, 18/18 geçti.
- **k3s'e client sertifikası:** k3s'in 6443'teki listener'ı CA adı göndermiyor; proxy boş listeyi "her issuer" sayıyor, host bağlaması aynı (`ae87686`).
- **Veritabanı desteğinin kapsamı:** yalnızca sandbox'taki uygulama için, yalnızca login, fazla soyutlama olmadan (`docs/database.md`). Postgres, Redis ve MySQL/MariaDB yazıldı; SQL Server ve MongoDB yok.
- **MCP server'ları:** bizim işimiz değil. Veritabanına sorgu atmak isteyen kullanıcıya kendi MCP server'ı önerilir; yazmıyoruz, yönetmiyoruz.
- **`47be686` commit mesajı:** o commit `complete`'te yok, konu bu hat için geçersiz.

---

## Öneriler (onay bekliyor)

Dosyanın başındaki "hiçbiri uygulanmadı" bu başlık için geçerli değil: bunlar 2026-12-22'deki düzeltmelerle koda girdi, kullanıcı hiçbirini onaylamadı.
Her satırda kodun şimdi ne yaptığı, nedeni, varsa bedeli ve geri alan commit'in adı var (`git log --grep '^net:'` ile bulunur).
Tek başına geri almak 2026-12-23'te, hepsi birleştikten sonra denendi: `names` ve `reg` `git revert` ile çakışmadan geri alınıyor, değiştirdikleri paketlerin testleri de geçiyor; `notebook`, `names` geri alındıktan sonra. `ca`, `email-push`, `patterns` ve `reset`'te yalnızca belgeler ya da bir test dosyası çakışıyor. Ötekilerin üzerine sonraki commit'ler kurulu, onlarda elle birleştirmek gerekir; aşağıdaki "Açılış, şirket ağı ve sandbox'ın araçları" bölümünde de.
Onaylanan satır yukarıdaki listeye geçer, geri alınanınki silinir.
**`email`, `net` ya da `dataloss-2` geri alınırsa önce `redactproxy reset -forget -workspace .`** (`-forget` olmadan yeni biçimde bir store kalabilir, aşağıdaki `reset` satırı), bu commit'lerin öncesine dönülürse de: eski sürüm yeni stand-in'leri tanımaz, sandbox'ın kendi metni sayar ve kullanıcının dosyasına gerçek değerin yerine yazardı. Unutulursa program açılmıyor ve bunu söylüyor (`standin.Check`; `dataloss-2`'den öncekiler "not a store file" diyor). Reset sandbox'ı, oturumlarını ve state'i siler. Öteki satırlarda reset gerekmiyor: store'daki değerleri kalan kurallar yeniden değerlendiriyor.

- **`email`, e-posta adresinin stand-in'i:** marker yerine `e<12 hex>@redacted.example.com`; kullanıcının dosyasında gerçek adrese dönüyor, kişisel veri kuralı aynı (hiçbir isteğe gerçek adres konmuyor), stand-in'i tutan commit push edilmiyor. Secret dosyasındaki (`.env`) adres, `noreply@` ve `example.com` dahil, eskisi gibi token; yalnızca biçimi adres. Neden: `@`'siz marker'ı Composer, setuptools, Django, Laravel ve Rails adres saymıyordu. Onaylanırsa D2'nin listesine girer. Geri alan: `email` commit'i.
- **`email-push`, IP, host adı ve JWT stand-in'i push'ta:** bunlardan birini tutan commit de, marker tutan gibi, push edilmiyor. Neden: remote'a gerçek değerin yerine stand-in gider. Bedeli: bugün geçen push'lar durur, örneğin fixture'ındaki kayıtlı yanıtta böyle bir stand-in olan. Geri alan: `email-push` commit'i.
- **`env`, `.env`'deki ayarlar ve manifest'teki sürümler:** secret dosyasında önce ada, sonra biçime bakılıyor. Adı parola, anahtar ya da token diyen değer gizli. Adı yalnızca girişle ilgili olan (`AUTH_...`, `COOKIE_...`) değer port, yol, süre ya da içinde sır olmayan URL ise açık, tek başına kelime ya da altı ve daha çok basamaklı sayı ise gizli. Varsayılan giriş (`postgres://postgres:postgres@...`) de açık; `778814b` bunu öteki dosyalarda yapmıştı. Manifest ve kilit dosyasında sürüm yerinden tanınıyor. Neden: uygulama marker'lı port ya da yolla açılmıyor, proje kurulamıyordu. Bedeli: böyle bir biçimi olan sır (`SIGNING_SALT=/etc/correct-horse`) ve kullanıcı adıyla aynı olan gerçek parola açık (`docs/opencode.md`, "A setting beside a secret"). Geri alan: `env` commit'i.
- **`dataloss-3`, güncellemeden sonra eski kuralların bulduğu:** store hangi kurallarla yazıldığını biliyor. Kurallar değişince yalnızca eskilerin bulduğu her değer yenilere soruluyor: bir ayar dosyasında parola adının altında dursa her yerde gizlerler miydi? (Gizli dosyadan gelen gizli dosyadaymış gibi, anahtar, adres ve kart biçimine göre, bir değerin parçası o değerle birlikte.) Hayırsa açık: beş haneye kadar sayı, sıradan sözcük, yer tutucu, ilk güncellemede bir de projenin kodundaki ad. Evetse gizli kalıyor, yeri silinmiş olsa da; hiçbir kuralın bulmadığı yerde bir şey gizliyorsa her açılışta konsolda `fp N` ile söyleniyor (en çok gizleyen on değer). Eski marker'lar her yerde çözülmeye devam ediyor. Neden: eski sürümün yanlışlıkla gizlediği reset'e kadar gizli kalıyordu; hepsini açmak ise sandbox'a yol veriyordu: `.env`'deki satırı siler, güncellemeyi bekler, değeri README'de okurdu. Bedeli: eski sürümün bazı yanlışları `fp`'ye kadar gizli kalıyor; gizli dosya dışında duran, sıradan bir sözcük olan ve satırı silinmiş parola (`password: sunshine`) adsız geçtiği yerde güncellemeden sonra açık. Ölçüldü: 15 gerçek repoda bu düzeltmelerden önceki sürümün bulduğu 57.998 değerin 46.646'sı açılıyor, 2.303'ü yalnızca bu kuralla gizli kalıyor ve 10.527 satırı boşuna gizliyor (hepsi gizli kalsaydı 964.433); çoğu çeviri metni, kenarında işaret kalan sözcük (`value=`) ve kodun string'lerindeki adlar (`googleDriveOAuth2Api`). Geri alan: `dataloss-3` commit'i; o zaman eski kuralların bulduğu her değer yeniden açılıyor (`dataloss-2`).
- **`dataloss-2`, UTF-8 olmayan metin:** UTF-16, UTF-32 ve Windows-1254 (eski Türkçe dosyalar; Latin-1 de böyle okunuyor) dosyalarda kurallar arıyor, stand-in dosyanın kendi kodlamasında duruyor. Neden: böyle bir `.env` sandbox'a olduğu gibi giriyordu. Bedeli: değeri iki kodlamadan yanlış olanda duran dosya projeksiyona girmiyor; PDF hâlâ okunmadan giriyor. push'tan önce böyle bir dosya da taranıyor. Geri alan: `dataloss-2` commit'i, push'taki kısmı `git-wide`.
- **`dataloss-2`, yazılamayan dosya:** disk dolu, dizin salt okunur ya da ad geçersizse hiçbir şey silinmiyor; sandbox dosyasını tutuyor, kullanıcıya nedeni bir kez söyleniyor, her geçişte yeniden deneniyor. git o dosya olmadan, gerçek dizindekiyle çalışıyor. Neden: dolu diskte agent'ın yeni dosyası siliniyordu. Geri alan: `dataloss-2` commit'i.
- **`dataloss-4`, oturum bitince:** sandbox durduktan sonra bir geçiş daha yapılıyor, son yazdıkları da alınıyor. O zaman da yazılamayan dosya (disk dolu) kaybolmuyor: son satır adını ve nedenini söylüyor, dosya sandbox'ın volume'unda kalıyor, bir sonraki açılış projeksiyonu yeniden kurmadan önce onu ayırıp yazıyor ve bunu söylüyor. Kullanıcı kendi dosyasını bu arada değiştirdiyse ya da sildiyse onunki geçerli, sandbox'ınki state dizininde (`conflicts/`). Hangi dosyaların kaldığı not edilemiyorsa (state dizini de dolu) konsol durmadan önce soruyor (`Stop anyway? [y/N]`, terminal yoksa sormuyor); yine de durdurulursa, ya da son geçiş yarıda kesilirse, sonraki açılış projedekinden farklı olan her dosyayı `conflicts/`'a koyuyor. Oraya da yer yoksa açılış dosyanın adını söyleyip duruyor, tek kopyayı silmiyor. Neden: dolu diskte Ctrl-C'den sonra agent'ın bir saatlik işi sessizce gidiyordu, konsol da "Your project stays as it is." diyordu. Bedeli: state dizininde klasör başına 64 KB; son geçiş yarıda kesildiyse kullanıcının o arada değiştirdiği dosyaların eski hâli de `conflicts/`'a giriyor; makine birden kapanırsa son bir saniyelik iş yine gidebilir. Geri alan: `dataloss-4` commit'i.
- **`dataloss-5`, okunamayan dosya ve dizin:** kullanıcının okuyamadığı dizin ya da dosya (veritabanı container'ının `./data/postgres`'i) ve sır ararken hata veren dosya tek başına dışarıda kalıyor; konsol adını ve nedenini bir kez söylüyor, geri kalan her şey sürüyor. Sandbox'ın yazdığı böyle bir dosya gerçek diske gitmiyor, sandbox'ta kalıyor. Dosya değişince ve her açılışta yeniden deneniyor. git çıktısında o dosyanın yerinde ilk satırı ve neden var; onu ekleyen push reddediliyor. Adıyla verilen `-mount` dosyası ya da `-env` değişkeni aranamıyorsa açılış adını söyleyip duruyor. Neden: okunamayan tek dizin git'siz projeyi hiç açtırmıyordu; hata veren tek dosya açılışı ad vermeden bitiriyor, oturumda sessizce eksik kalıyor, git'in bütün çıktısını kapatıyordu; bir okuyucudaki panic proxy'yi düşürüyordu. Bedeli: sandbox'ta duran bir dosya sonradan aranamaz olursa oradan çıkarılıyor (sandbox'ın diske gitmemiş hâli `conflicts/`'a). Geri alan: `dataloss-5` commit'i.
- **`history`, git geçmişindeki sır:** `git log -p`, `show`, `diff`, `stash show` ve `blame` bir dosyanın satırlarını basınca proxy o sürümü diskteki dosya gibi okuyor: adıyla, diliyle, kodlamasıyla, `+` ve `-` işaretleri olmadan, eski ve yeni sürümü ayrı ayrı. Bulunan değer o andan sonra bilinen değer, hâlâ duruyorsa dosyalarda da gizli. Windows-1254 ve UTF-16 dosya git çıktısında da UTF-8 olarak gösteriliyor; gösterilemeyen dosyanın yalnızca kendi satırları çıkmıyor, yerine nedenini söyleyen bir satır geliyor. Push'tan önceki tarama da dosyanın dilini biliyor. Neden: kodda durup `.env`'e taşınan parola (`setPassword("…")`, `const password: string = "…"`) dosyada gizli, geçmişte açıktı; `-U0`'da `BEGIN` satırı görünmeyen private key de. Bedeli: süre (son 50 commit'in `log -p`'si işlemcide 2,2 yerine 3,3 saniye, büyük dosyalarda birkaç satır değişmişse 1,0 yerine 2,9; 1.000 commit ise 146 yerine 41, çünkü uzun çıktı artık tek parça okunmuyor; içinde binlerce test parolası olan JSON'da daha uzun: 5 sürüm, her birinde 1.500 parola, 2,1 yerine 13,7); push'ta koda yazılmış parola artık onay istiyor. Eski bir commit'teki parola bugünkü kodda ad olarak da geçiyorsa (`s3_bucket`), git onu gösterdikten sonra kodda da marker oluyor ve kod sandbox'ta derlenmiyor (KNOWN GAP); ayar dosyasındaki parolada bu önceden de böyleydi, şimdi koda yazılmış olanda da. Okumanın sınırı: `bounds`. Geri alan: `history` commit'i.
- **`bounds`, git çıktısında okumanın sınırı:** git'in bastığı satır, dosyanın o sürümüyle birlikte okunamıyorsa artık çıkmıyor; yerine nedenini ve ne yapılacağını söyleyen bir satır geliyor (`ask for fewer files or commits`). Sınırlar: git'in çalışması ve okuma için birlikte bir buçuk dakika, sürüm başına 16 MiB. git iki dakikada bitmezse o ana kadar bastığı da gösterilmiyor. git'in birleştirdiği dosyada (merge, rebase) okunamayan bir sürümden gelmiş olabilecek satır bütünüyle gizli. Push'tan önceki tarama eklenen satırları, remote'ta zaten duran komşularıyla birlikte okuyor. Trailer'ın değerini anahtarı olmadan basan biçim (`valueonly`, ya da araya `:` ve `=` dışında bir şey koyan `key_value_separator`) yalnızca `Reviewed-by` gibi anahtarlarda var. Neden: ne kadar basılacağını sandbox seçiyor. Kendi 100.000 satırını ya da büyük dosyalarını eski bir commit'in önüne koyunca oradaki parola, üstündeki ad okunmadan basılıyor ve açık çıkıyordu. Bedeli: 37 repoda 370 komutun (`show`, `log -p -5`, `diff HEAD~20` gibi) yalnızca birinde satır eksildi: bütün geçmişi basan 14 MB'lık `log -p`'de. Orada, başka işlerle çok yüklü bir makinede, 2.874 dosya yamasının 149-169'u çıkmıyor (önce 3). Okuma işlemcide yaklaşık %5 daha uzun. Push'ta, adı eklenen satırda değil de üstündekinde duran parola artık onay istiyor. Geri alan: `bounds` commit'i.
- **`patterns`, git'e verilen desen:** `git ls-files 'certs/8*'`, `log -- 'certs/8*'`, `tag -l 'deploy-8*'`, `branch --list`, `describe --match` ve `ls-remote`'taki desen dosya, dizin, tag ve branch adlarına sandbox'ın gördüğü hâliyle uygulanıyor. Eşleştiren yine git; proxy ona yalnızca desenin belirsiz bıraktığı gizli adları tek tek söylüyor: al ya da alma. İçinde gizli bir şey olmayan ad için hiçbir şey değişmiyor. Neden: git deseni gerçek adla karşılaştırıyordu, sandbox addaki adresi ya da müşteri e-postasını karakter karakter sorarak bulabiliyordu; "eşleşme yok" hatası ve çıkış kodu da aynı cevaptı. Bedeli: gizli bir ada uyan `clean 'x*'`, desenli `log --follow` ve refspec'te adın yarısı yerine duran yıldız (`refs/heads/deploy-8*`) reddediliyor; `log`, `show` ve `rev-list`'e verilen ilk desen geçmişteki dosya adlarını bir kez okuyor (12.000 ad için bir saniye, bir dakikayı geçerse ret). Açık kalan (KNOWN GAP): `.gitignore` ve `.gitattributes` içindeki desenler gerçek adla karşılaştırılıyor, git'in listeleri de gerçek ada göre sıralı; ikisi de aynı soruya hâlâ cevap veriyor. Geri alan: `patterns` commit'i.
- **`git`, dosyaya kodlama veren öznitelik:** `.gitattributes`'taki `working-tree-encoding` ve `ident` proxy'nin git'inde geçmiyor. Kullanıcının `.git`'inde bunun için hiçbir şey değişmiyor, kendi git'i aynı anda da kendi öznitelikleriyle çalışıyor. Diskte böyle bir kodlamada (UTF-16) duran bir dosyayı commit'e alacak ya da üzerine yazacak komut reddediliyor ve dosyanın adını söylüyor; branch'in getirdiği dosya UTF-8 yazılıyor, git bunu bildiriyor. Neden: `.gitattributes`'ı sandbox da yazıyor, UTF-16'ya çevrilen dosyadaki parolayı hiçbir kural bulamıyordu. Bedeli: böyle dosyası olan repoda `add -A`, `commit -a`, `switch` ve `merge` host'ta çalıştırılıyor (338 gerçek `.gitattributes`'tan birinde bu öznitelik var, o da UTF-8 diyor, yani etkisiz). Geri alan: `git` commit'i.
- **`git`, Gradle wrapper'ını git yazınca:** git'in diske koyduğu `gradle-wrapper.jar` Gradle'ın yayımladıklarından değilse ve daha önce diskte durmuyorsa geri alınıyor, yerindeki eski dosya geri konuyor. Neden: `jar`'daki denetim yalnızca sandbox'ın dosyaya yazdığını görüyordu; `git mv` ile sandbox'ın kodu kullanıcının `./gradlew`'ine girebiliyordu. Bedeli: listede olmayan kendi wrapper'ı yalnızca başka bir branch'te duruyorsa, o branch'e sandbox'ta geçince jar eksik kalıyor; host'ta checkout ile geliyor. Geri alan: `git` commit'i.
- **`git`, push'tan önceki tarama:** git'in ikili saydığı dosya da taranıyor; commit yerine bir dosyayı ya da dizini gösteren tag push edilmiyor. Neden: `.gitattributes`'a `-diff` yazınca dosyadaki sır sorulmadan remote'a gidiyordu. Bedeli: içinde anahtara benzeyen metin olan ikili dosya onay istiyor (1.044 gerçek dosyada 22: veritabanı, `.exe`, `.dll`, `.bin`; resim, font, PDF ve arşivde hiç yok). Geri alan: `git` commit'i.
- **`hash`, dosyanın hash'inden kısa değer (yalnızca soru, kod yok):** git'in gösterdiği hash (`rev-parse HEAD:config.yml`, diff'teki `index` satırı) gerçek dosyanınki. Dosyanın gerisini bilen sandbox, dört haneli bir PIN'i ya da bir listedeki kelimeyi hash aynı çıkana dek deneyip bulabiliyor (`TestFileHashTellsAShortValue`, KNOWN GAP). Tahmin edilemeyen değer güvende. Ya böyle kalır ya da hash'ler gizlenir; ikincisinde hash ile çalışan git komutları sandbox'ta bozulur.
- **`home`, sandbox'a verilen klasör:** `launch` ev klasörünü, onu içeren klasörü, sistem klasörlerini ve içinde proxy'nin kendi klasörü (store ve anahtarı) olan klasörü açmıyor. Projeye benzemeyen klasörde (Masaüstü, İndirilenler, programların ayar klasörleri, yan yana üç ya da daha çok repo) soruyor; `y` yazılmazsa açmıyor, cevabı hatırlıyor. `-any-folder` sorulmadan açıyor. Sandbox'ın eklediği dosyaya grup ve öteki kullanıcılar için yazma izni konmuyor. Neden: ev klasöründe açılınca kullanıcının bütün dosyaları, proxy'nin store'u ve anahtarı sandbox'a giriyordu. Bedeli: böyle bir klasörde ilk açılışta bir soru; soracak terminal yoksa (script) `-any-folder` olmadan açılmıyor. Geri alan: `home` commit'i.
- **`doors`, sandbox'ın başka yere taşıdığı marker:** "bu yerde sır değil" kuralları (sürüm adı, SVG çizimi, açık adresin parçası, paket satırı) bilinen değer için yalnızca kullanıcının dosyasında, onun yazdığı hâliyle geçerli. Git çıktısında, yanıtta, dosya adında ve cluster'daki komutun çıktısında bilinen değer orada da gizli. Dosya yazılmadan önce sandbox'ın ne göreceğine bakılıyor: açıkta kalacak değer o andan sonra da gizleniyor (düz kelimede nerede, sonraki satır); bu yetmiyorsa (bir-üç karakter, JSON'daki sayı) gerçek dosyada marker kalıyor. Bir isteğin içinde gerçek değeri alan servisin bütün yanıtlarında o değer gizli, düz kelime de (`store.SendTo`). Neden: `version: <stand-in>` yazan sandbox gerçek adresi okuyabiliyordu; `git log --format='version: %s'` ile de. Bedeli: bilinen bir adresle ya da parolayla aynı olan sürüm git çıktısında ve yanıtta stand-in; `kubectl exec`, `logs` ve `cp`'de dört parçalı her sürüm öyle; bir servise giden düz kelime o servisin yanıtlarında `fp`'ye kadar marker; satır saran ya da dosya adı üreten git biçimleri reddediliyor, `--stat` genişliği yok sayılıyor. Git'in satır taşıması (merge, revert, rebase, cherry-pick, stash pop) da kapalı: bir satırda gizli olan değer, git o satırı hangi dosyaya koyarsa koysun gizli; bunun için projeksiyon git bitene kadar bekliyor (`git pull`'un indirmesi bundan önce, o sırada dosyalar akıyor). Açık kalan: bir servisin birleştirdiği (merge düğmesi) ve satırı bu oturumda hiç görülmemiş dosya sürümü kullanıcının dosyası sayılıyor. Geri alan: `doors` commit'i.
- **`widen`, sandbox'ın taşıdığı düz kelime yalnızca taşındığı yerde:** yalnızca bulunduğu yerde gizli olan değerin (düz kelime, dört-beş haneli sayı, kodda da ad olan tahmin) marker'ını sandbox hiçbir kuralın bulmadığı bir yere yazınca kelime artık bütün projede değil, orada gizleniyor: o satırda (dosyanın adı değişse, dosya kopyalansa ya da bölünse, satırın bir yanı değişse de), git'in o satırdan bastığında ve taşıdığında, bir de o dosyanın sandbox'ın açık okumadığı öteki satırlarında. Öteki dosyalar, dosya ve dizin adları olduğu gibi. Yer, store'da kelimenin yanındaki harflerin anahtarlı toplamıyla duruyor. Neden: `MYSQL_PASSWORD: admin` olan compose.yml'e marker'la sıradan bir healthcheck eklemek `from django.contrib import admin`'i her dosyada marker yapıyordu (30 sıradan düzenlemenin 14'ü böyleydi, şimdi hiçbiri); kullanıcı `fp` yazana kadar kod sandbox'ta çalışmıyordu. Bedeli: kullanıcının o dosyaya kelimeyle yazdığı yeni satır marker görünüyor, sandbox kendi satırını silse de (`fp` bitiriyor); kullanıcının başka dosyaya alıp kelimenin iki yanını da yeniden yazdığı satır açık. Her yerde gizleme yalnızca yerin söylenemediği durumda kaldı: git'in kendi okuduğu dosyalar (`.gitattributes`, `.gitmodules`, `.mailmap`, `.git-blame-ignore-revs`) ve on binden çok yer; güçlü değerler eskisi gibi her yerde. Geri alınırsa eski sürüm yerlerin kaydını okumuyor: taşınmış kelimeler o yerlerde açık görünüyor. Geri alan: `widen` commit'i.
- **`reset`, sandbox'ın taşıdığı değerler kalıyor:** sandbox marker'ı hiçbir kuralın bulmadığı bir yere yazınca (parola `MYSQL_PASSWORD:` satırından komutun argümanlarına, PIN bir yoruma) değerin orada durduğunu yalnızca projenin store'u biliyor. `redactproxy reset` store'u silince sonraki sandbox değeri açık okuyordu. Şimdi `reset` bu değerleri yerleriyle birlikte kendiliğinden yeni bir store'a alıyor ve kaç tane olduğunu bir satırda söylüyor; `-forget` onları da siliyor. Store açılamıyorsa (anahtar kayıp ya da başka) alınamıyor: `reset` sormadan önce bunun ne demek olduğunu söylüyor. Güçlü değer için store artık sandbox'ın onu taşıdığını da yazıyor. Bedeli: `reset`ten sonra `~/.redactproxy/<proje>`'de bu değerlerin şifreli store'u duruyor; kuralların yanlışlıkla sır saydığı ve sandbox'ın yeni bir satıra da yazdığı değer `reset`ten sonra da gizli (`fp` ya da `-forget` bitiriyor). Açık kalan: başka klon, ikinci work tree, başka yol ve başka bilgisayar boş store'la başlıyor; bu sürümden önce taşınmış güçlü değerin işareti yok; sandbox'ın sildiği satır yüzünden artık yalnızca kullanıcının kendi kopyasında duran değer `reset`ten sonra açık. Geri alan: `reset` commit'i.
- **`pairs`, adı ve değeri ayrı duran sır, komut seçeneği:** aynı nesnede duran ad ve değer (`{"name": "DB_PASSWORD", "value": "…"}`, Terraform, YAML, XML, kod; sırası fark etmiyor), seçeneğin arkasındaki değer (`--password …`, `docker login -p …`), `ENV X …`, SQL'in `PASSWORD '…'`'i, alt satırda duran değer ve cookie artık gizli. Neden: denenen 211 yerin 141'inde sır açık kalıyordu, şimdi 33'ünde. Bedeli: 268.906 gerçek dosyada yeni gizlenen 236 değerden 6'sı sır değil; hepsi yalnızca bulunduğu yerde gizli. Açık kalan: programın kendi söz dizimindeki parola (`vault login …`), kodda yalnızca harften oluşan parola bir etiketin yanındaysa (`{label: 'Database password', value: 'sunshine'}`). Geri alan: `pairs` commit'i.
- **`words`, metin olduğu yerinden belli olan değer:** dil dosyasında anahtar adının arkasındaki metin (`'password' => 'mot de passe'`, `"API key": "API-kulcs"`) yalnızca bulunduğu yerde gizli, başka dosyada aranmıyor. Dil dosyası yolundan belli: `lang/`, `locales/`, `i18n/`, adında dil ve ülke (`messages_pt_BR.properties`) ya da `.po`, `.resx` gibi bir biçim. İki yerde daha öyle: tabloda yan yana duran en az üç hüküm hücresinde (`| Pass: data-model and contracts omitted |`) cümlenin ilk kelimesi, bir de var olamayacak host'un (`@host`, `.example`, `.invalid`) önündeki kelime. Ayarda, kodda ve README'de iki kelimelik parola, `abcd1234` ve `test-key` eskisi gibi her yerde aranıyor. Yalnızca harften oluşan parola, sekiz harf ve daha uzunsa ve metin gibi okunmuyorsa artık her yerde aranıyor (`3ab42cc`'deki kuralı daraltıyor: 16 rastgele harfin %37'si kelime sayılıyordu, şimdi %0,2'si). Sürüm, bölüm ya da OID olarak yazılmış dört sayı adres sayılmıyor. `CREDS_KEY` ve `CREDS_IV` sır adı. Neden: bir satırdan öğrenilen çeviri, cümle ya da sürüm bütün dosyalarda marker oluyor, geçtiği binary dosya hiç verilmiyordu: 26 repoda 138.257 satır ve 205 dosya adı; `binary` ile birlikte 838 satır ve 32 dosya adı kaldı. Bedeli: yalnızca dil dosyasında duran ve kelimelerden oluşan gerçek parola (`config/locales/en.yml`'de `demo_password: "iki kelime"`) başka yerde açık; sürüm gibi yazılmış adres (`bump gateway to 52.14.23.67`) da, başka bir yerde adres olarak bulunmadıysa. Geri alan: `words` commit'i.
- **`code`, kaynak dosyada tahmin:** anahtar adıyla ya da host biçimiyle bulunan değer kaynak dosyada yalnızca string'de, yorumda ve etiketler arasındaki metinde sayılıyor. Kelime gibi okunan ve oturum başlarken bir kaynak dosyanın kodunda da ad olan değer (`time.Local`, `string|null`) yalnızca bulunduğu yerde gizleniyor; sandbox marker'ını başka bir yere yazarsa o andan sonra orada da (`widen` satırı, konsolda bildirimle). Neden: adlar kodda marker'a dönüyor, derleme bozuluyordu. Bedeli: kodda ad olarak da geçen gerçek bir parola başka dosyada, git çıktısında ve yanıtta açık; ötekiler `docs/live-projects.md`'de. Paranoid modda ad kuralı kapalı (`docs/opencode.md`, "A known value in clear"; `store.Names`). Geri alan: `code` commit'i.
- **`swallowed`, bir değerin üstündeki ve aralarındaki kelime:** alt alta duran değerler (tek sütunlu tablo, token listesi) tek marker değil artık: her satırın kendi marker'ı var, sütunun adı ve aradaki tek kelimelik satır açık. Yalnızca her satır bütün bir değer ya da kelimeyse; tanınmayan bir satır varsa hepsi eskisi gibi tek değer. Neden: sandbox tablonun adını ve satır sayısını görmüyordu, bir satırı silince gerçek dosyada bütün tablo siliniyordu. Bedeli: token'ların üstünde ya da arasında duran tek kelimelik parola açık kalır (`Sommer`); satırlara bölünmüş, önünde adı olmayan bilinen bir parola cümlesi de. Geri alan: `swallowed` commit'i.
- **`long`, uzun sırlar:** adla bulunan değerin 512 karakter sınırı kalktı; 8 KiB'dan büyük değerin kendisi store'a girmiyor, parçalarının anahtarlı toplamları giriyor ve değer her yerde gizleniyor. Neden: uzun sır açıkta kalıyordu, 8 KiB'dan büyüğü ise git çıktısında ve adı değişen dosyada. Bedeli: tek başına duran, 32 karakterden kısa parçası açık. Geri alan: `long` commit'i.
- **`forms`, adı başka biçimde verilen secret'lar:** tipli, varsayılan değerli ve dönüştürülen değerler, setter'lar, header'lar, ortam ve ayar çağrıları, `ENV["X"] = "..."` ve `<add key= value=>` de secret sayılıyor, JSON'daki `Authorization` da; direnv'in `.envrc`'si `.env` gibi okunuyor. Bu biçimlerde key ve token adlarının arkasındaki, kelimelerden oluşan değer açık kalıyor (`os.Setenv("OPENAI_API_KEY", "test-openai-key")`). `${X:?metin}`'deki metin, Digest header'ının alan adları ve varsayılan kullanıcı adına eşit parola (`${POSTGRES_USER:-billing}` ile `billing`) artık sır değil. Neden: 226 repoda 169 değer yeni bulundu, 11'i secret değil; kelimelerden oluşanlar neredeyse hep ad. Bedeli: o 11 yanlış alarm; kelimelerden oluşan gerçek bir key açık kalır (microblog'un `you-will-never-guess`'i); projedeki `.mcp.json`'da duran token artık gizli, ilk kullanımı bir kez console onayı istiyor. Geri alan: `forms` commit'i.
- **`providers`, sağlayıcı anahtarları, cüzdan cümlesi ve yerinden belli olan secret'lar:** Notion, Supabase, Braintree, Doppler, Discord, Fernet ve Azure anahtarları biçimlerinden tanınıyor. BIP39 listesinden 12-24 kelimelik, sağlaması tutan bir cüzdan cümlesi adı olmadan da gizli. Parola ya da anahtar alan yerdeki değer (`new PDO(dsn, "app", "...")`, `jwt.sign(payload, "...")`, sunucu ayarındaki header, içinde yalnızca parola olan `secrets/db_password.txt`, git geçmişinde ve push'ta da) adıyla yazılmış gibi okunuyor. `curl -u app:...`'de parola kendi başına bir değer. Neden: ikinci incelemede bunlar açıktı. Bedeli: 226 deponun 279.184 dosyasında yeni bulunan 146 yerin 5'i yanlış alarm (`TestNamesThatHoldNoKey` ve `TestWordInAPlace`'te işaretli). Bilerek açık kalanlar: herkesin bildiği cümleler (Hardhat, Ganache), Azure emülatörlerinin anahtarları ve sağlaması tutmayan adsız cümle. Geri alan: `providers`.
- **`notebook`, satırlara bölünmüş secret'lar:** Jupyter hücresi kendi dilinde bir dosya gibi okunuyor. Bir listeye, `echo` satırlarına ya da log satırlarına bölünmüş özel anahtar satır satır gizli, başı ya da sonu eksik olsa da. Web adresinin yolundaki, arasında boşluk olan üç ve daha çok kelimelik parola cümlesi yalnızca yerinde gizli. Neden: ikinci incelemede bunlar açıktı. Bedeli: adresteki bir sayfa başlığı da aynı biçimde, o da yerinde gizleniyor. Geri alan: `notebook`.
- **`names`, başka dildeki adlar:** 25 dilde parola, gizli anahtar, API anahtarı ve token adları (`şifre`, `senha`, `Passwort`, `密码`) İngilizceleri nerede sayılıyorsa orada sayılıyor. Neden: arkalarındaki parola açıktı. Bedeli: 268.522 dosyada 44 yeni bulgunun 29'u yanlış alarm, hepsi çevrilmiş metinlerde. **Soru:** Çince, Japonca ve Korece'de kelimeler arasında boşluk yok; böyle bir adın arkasındaki, rakamsız ve bu harflerden en az dördü yan yana olan değer cümle sayılıyor (`密码：请联系管理员`). Yalnızca bu harflerle yazılmış bir parola da bu yüzden açık. Böyle kalsın mı? Geri alan: `names`.
- **`binary`, çeviri kataloğu ve fonttaki adres:** `.mo`, `.ttf`, `.otf` ve `.eot` dosyalarının metin alanlarındaki e-posta adresi, telefon, IP ve host adı aynı sayıda baytla örtülüyor (`redacted` ve değere özgü harfler), dosya projeksiyona giriyor. Gerçek diske adresin kendisi dönüyor; dönemiyorsa (arşiv, örtünün içinden kesilen ya da harfi değişen dosya) dosya sandbox'ta kalıyor ve kullanıcıya söyleniyor. Neden: çevirmenin ya da tasarımcının adresi yüzünden altı repoda 120 katalog ve font eksikti, uygulama dilini, build fontunu bulamıyordu. Bedeli: ikili dosyada yalnızca bilinen değer aranıyor, yani adresi olduğu için bugüne kadar girmeyen bir katalogda, başka hiçbir yerde geçmeyen bir parola varsa artık okunuyor (adresi olmayan katalogda önceden de okunuyordu). Sandbox'ın sıkıştırdığı dosyada (woff2, zip) ve metne kesilip alınan parçada örtü kalıyor, adres dönmüyor. Geri alan: `binary` commit'i.
- **`net`, IP aralıkları:** aralığın stand-in'i aynı uzunlukta, host bitleri sıfır bir aralık; geniş olanı `240.0.0.0/4` ya da `4000::/3` içinden. Kimsenin ağı olamayacak kadar geniş aralık (`/0`-`/6`, örneğin `128.0.0.0/1`) sır sayılmıyor, bilinen adres de açık bir adresin yalnızca parçasıysa proje dosyasında ve sandbox'ın gönderdiğinde değiştirilmiyor (git çıktısında, yanıtta ve dosya adında gizli). Neden: aralık listesi okuyan kod host bitli stand-in'de duruyordu, ikinci `/16` marker'a dönüyordu; `/0`-`/6` uzunluğunda her aralığa ayrı stand-in yetmiyor. Yalnızca `/0`-`/6` için: `internal/store/store.go`'daki `widest`. Geri alan: `net` commit'i.
- **`ip-boundary`, çizimdeki sayılar:** bütünüyle çizim olan bir öznitelikte (`d="M..."`, `<polygon>` ve `<polyline>`'daki `points="..."`, tek satırda) IP biçimli sayılar adres sayılmıyor, bilinen bir adresin rakamları olsa da; dosyada ve sandbox'ın yazıp gönderdiğinde. Git çıktısında, yanıtta ve dosya adında orada da gizli. Neden: ikonlar bozuluyor, ikondan öğrenilen uydurma adres başka ikonları da bozuyordu. Bedeli: böyle bir özniteliğin içine yazılmış gerçek adres açık kalır. Geri alan: `ip-boundary` commit'i.
- **`ca`, Turborepo altında Node:** launcher sandbox'ın `NODE_OPTIONS`'ına, kullanıcınınkinin arkasına, `--use-openssl-ca` ekliyor. Neden: Turborepo görevlere `NODE_EXTRA_CA_CERTS` ve `SSL_CERT_FILE` geçirmiyor, Node proxy'nin CA'sına güvenmiyordu. Bedeli: `NODE_OPTIONS`'ında `--use-bundled-ca` olan Node açılmıyor. Geri alan: `ca` commit'i.
- **`jar`, Gradle wrapper'ı:** arşivler projeksiyona girmiyor, tek istisna SHA-256'sı Gradle'ın yayımladıkları arasında olan `gradle-wrapper.jar`; sandbox'ın değiştirdiği, listede olmayan jar gerçek diske yazılmıyor. Neden: onsuz `./gradlew` başlamıyor. Bedeli: listeyi her sürümden önce yenilemek (`tools/gradle/update.sh`). Geri alan: `jar` commit'i.
- **`limit`, ilk projeksiyonun süresi:** launcher'ın 600 saniyelik sınırı kalktı; dosyalar ilerledikçe bekliyor, on dakika ilerleme olmazsa duruyor. Neden: büyük repo yavaş makinede 600 saniyeye yaklaşıyor. Geri alan: `limit` commit'i.
- **`reg`, yayımlanmış dosyalar:** yalnızca yayımlanmış dosya sunan yedi host'un (`gateway.publishedFiles`: PyPI, Go, RubyGems, crates.io, Maven Central) kimliksiz isteğe yanıtı, içinde bilinen değer olsa da olduğu gibi geçiyor ve log'a yazılıyor. Neden: maske ya da kesme pip'in ve Go'nun hash kontrolünü bozuyor, hangi açık metnin sır olduğunu da söylüyordu. Bedeli: birinin yanlışlıkla yayımladığı token sandbox'a açık gelir. Geri alan: `reg` commit'i.

### Açılış, şirket ağı ve sandbox'ın araçları

`final` birleştirmesiyle geldiler; geri alan commit onun içinde, adıyla bulunur. "Soru" yazanlarda bir karar bekleniyor.

- **`release`, ilk yayın (yalnızca kullanıcı yapabilir):** README'nin ilk satırındaki kurulum betiği ancak bir sürüm yayınlanınca var; o güne kadar kullanıcı programı kendi derliyor. Gereken: herkese açık repo, `v*` etiketini yalnızca sahibine bırakan kural, `homebrew-tap` reposu, `v0.1.0` etiketi, taslağı onaylamak ([releasing.md](releasing.md)). Ad (`hamza-cskn/redaction-proxy`, `redactproxy`) değişecekse ondan önce. İki iş akışı, macOS ve Windows hiç denenmedi. Geri alan: `release` ve `ci`.
- **`network`, şirket proxy'sinin arkasında adres denetimi:** `HTTPS_PROXY`'den geçen istekte adın hangi adrese gittiği görülmüyor, adı proxy çözüyor; onun yerine, karşı tarafın sertifikası o ad için geçerli değilse isteğin tek baytı gönderilmiyor. Neden: böyle ağlarda başka yol yok. Bedeli: iç ağdaki bir adrese boş bir TLS "merhaba"sı ulaşabilir. Geri alan: `network`.
- **`network`, proxy'den geçmeyenler:** şifresiz `http://`, veritabanı, SSH ve içine bakılmadan geçirilen TLS doğrudan gidiyor; ağ yalnızca proxy'ye izin veriyorsa çalışmıyorlar. Neden: orada karşı tarafın kim olduğu doğrulanmıyor, izinli bir ad iç ağa çevrilse fark edilmezdi. SSH ileride sunucunun `known_hosts`'taki anahtarıyla geçirilebilir. Geri alan: `network`.
- **`network`, şirketin sertifikası:** bilgisayarın güvendiği şirket CA'sı her adres için geçerli, model için de. Neden: bilgisayardaki öteki programlar da öyle yapıyor. Bedeli: bağlantıyı açıp okuyan bir şirket modele gideni de okur. Geri alan: `network`.
- **`network`, okunmayan proxy ayarları:** SOCKS proxy, PAC dosyası ve yalnızca macOS ya da Windows ayarlarında duran proxy okunmuyor; kullanıcı `HTTPS_PROXY`'yi kendi yazıyor. Neden: denenecek bir Mac ve Windows yoktu.
- **`images`, imajları launcher derliyor:** eksik imaj ilk açılışta bilgisayarda, gerekiyorsa şirket proxy'sinden geçerek derleniyor (yaklaşık 2,5 GB, birkaç dakika); temel imajı Docker kendi ayarıyla indiriyor. Neden: `make images` Go ve make istiyordu. Hazır imaj ayrı bir karar: 11. Geri alan: `images and preflight` ve `images`.
- **`uv`, `pnpm` ve `yarn` sandbox imajında:** projenin paketlerini agent bunlarla da kurabiliyor. Bedeli: 40 MB; `pnpm` ve `yarn`, projenin istediği sürümde, ilk kullanımda npm'den iniyor. Geri alan: `uv, pnpm and yarn`.
- **`uv`, daha yeni Python (soru):** sandbox'ta 3.11 var. Yenisini `uv` `releases.astral.sh`'tan indiriyor; bu adres hazır izin listesinde değil, konsolda `allow releases.astral.sh` yazmak gerekiyor. Eklensin mi? Orada yalnızca `uv`'yi yapanların dosyaları var, `github.com` gibi herkesin yazdığı bir yer değil.
- **`uv`, kurulan paketler kalıyor:** sandbox'ın kurduğu `node_modules`, `.pnpm-store`, `.venv` ve `venv` sonraki açılışta da duruyor; kullanıcının kendi paketlerine dokunulmuyor, diskine bir şey yazılmıyor. Neden: her açılışta yeniden kurmak dakikalar alıyor. Bedeli: sandbox'ın oraya, o gün sır olduğu bilinmeyen bir değerle kopyaladığı şey açık kalır, kötü bir paket de; ikisini de `redactproxy reset` siler. Geri alan: `uv, pnpm and yarn`.
- **`tui`, OpenCode'un penceresi:** bilgisayara kurulmuyor, sandbox imajından ayrı bir container'da açılıyor. Neden: önceden bilgisayarda OpenCode'un tam o sürümü, yani Node ve npm de gerekiyordu. Bedeli: kopyalanan metin terminal destekliyorsa panoya gidiyor, macOS'un Terminal'inde fn, GNOME Terminal'de Shift basılıyken seçmek gerekiyor; kendi tema, kısayol ve eklentileri yalnızca `redactproxy tui -host` ile geliyor. Geri alan: `tui`.
- **`tui`, yazılan istemlerin geçmişi:** OpenCode'un penceresi yazılanları ve seçilen modeli `~/.redactproxy/<proje>/tui`'de tutuyor: şifresiz, yalnızca kullanıcıya açık, `reset` siliyor. Neden: normal OpenCode da ev klasöründe tutuyor. Bedeli: isteme elle yazılan bir parola orada durur. Geri alan: `tui`.
- **`model key`, model anahtarı:** bir kez soruluyor, kullanıcı isterse anahtarlıkta tutuluyor, bütün projeler için bir tane (proje başına `export` ile). Anahtarlığı olmayan Linux'ta hiçbir yere yazılmıyor, her yeni terminalde soruluyor. Neden: anahtarsız açılış önceden yedi değişken adı yazıp duruyordu. Geri alan: `model key`.
- **`images and preflight`, Docker'ın hâli:** Docker durmuşsa Mac'te sorup başlatıyor, Linux'ta (`sudo` gerekiyor) yalnızca komutu yazıyor. Rootless Docker'da açılmıyor, Podman'da "yalnızca Docker" diyor: sandbox'ın ağı (macvlan) orada kurulamıyor (10). Geri alan: `images and preflight`.
- **`messages`, `reset` soruyor:** terminalde ne sileceğini söyleyip soruyor (`-yes` ile sormuyor), betikten çağrılınca eskisi gibi sormadan siliyor. Geri alan: `messages`.
- **`polish`, konsoldaki cevap ne kadar geçerli:** `approve` sonraki açılışlarda da geçerli, `deny` yalnızca sandbox durana kadar. Soru bunu yazıyor; ikisi de numarasıyla geri alınıyor (`deny 0`, `approve 0`), `list` ikisini de gösteriyor. Neden: `approve` eskiden de kalıcıydı; `deny` ise yalnızca o soruyu siliyordu, agent yeniden deneyince soru yeniden geliyordu. Bedeli: bir kez verilen izin geri alınana kadar geçerli, reddedilen de sonraki açılışta yeniden soruluyor. Geri alan: `polish`.
- **`host.docker.internal:7100` (soru):** kullanıcı konsola `allow host.docker.internal:7100` yazarsa sandbox arayüzün portuna ulaşıyor; parolasız giremiyor, onay veremiyor. Bu adres hep kapalı mı tutulsun?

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

**Şu an:** `launch`, proxy ve sandbox imajını ilk açılışta kullanıcının bilgisayarında kendisi derliyor. Yayın için ayrı bir onay gerekiyor (D6), verilmedi. B için gereken dosyalar hazır, hiçbiri yayınlanmadı: [releasing.md](releasing.md).

**Sorun:** Kurulum "hızlı" değil: yayın çıkana kadar Go gerekiyor; ilk açılışta sandbox imajı derleniyor ve helm, gh, AWS CLI gibi araçları indiriyor.

**Seçenekler:**
- **A. İmajları bir registry'de yayınlamak** (imzalı, digest ile pinli). Artısı: `launch` tek komut. Eksisi: yayın ve güncelleme sorumluluğu; içindeki OpenCode ve Claude Code'un yeniden dağıtım şartları; kullanıcı derlemediği bir proxy'ye secret emanet ediyor.
- **B. Yalnızca launcher binary'sini yayınlamak, imajları ilk açılışta yerelde derletmek.** Artısı: imaj dağıtımı yok. Eksisi: ilk açılış uzun, build ağa çıkıyor. **İmaj kısmı yapıldı:** `launch` eksik imajları kendi içindeki dosyalardan derliyor, `make images` gerekmiyor (`docs/opencode.md`, "Running it"). Binary'yi yayınlamak karar bekliyor.
- **C. Olduğu gibi kalsın.** Kaynak koddan kurulum.

---

## 12. İlk taramada dil sunucusu (LSP) ya da tree-sitter

**Şu an:** Tarama kaynak dosyayı kendi okuyucusuyla okuyor (`internal/detect/source.go`): 20 dilde string'i, yorumu ve kodu ayırıyor, sözdizimi ağacı kurmuyor. Bir değerin adını, önünde duran kod söylüyor (`internal/detect/forms.go`).

**Sorun:** Adı orada durmayan secret kaçıyor. Ölçüm (2026-12-22, 226 repo, 168.801 kaynak dosya): bilinen biçim (ad, `=` ya da `:`, tırnak) 6.656 yerde, 6.577'si bulunuyor. Başka biçimlerde 2.880 yer kaçıyordu. Tipli, varsayılan değerli, dönüştürülen, setter ve header biçimlerinin artık kuralı var; onlarda kalan, kelimelerden oluşan test değerleri (`test-token`). Asıl kalan 2.424 yer, aralarında bağ görünmeyen iki string ve başka çağrılar (`form.append("password", "…")`): okunanların neredeyse hepsi ad, hiçbiri kullanılan bir secret değil. Bunu ağaç da çözmüyor: iki string'in aynı çağrıda durduğunu söylüyor, birinin secret olduğunu değil.

**Seçenekler:**
- **A. Dil sunucusu.** Artısı: tipi ve tanımı biliyor, çağrının ne yaptığını izleyebiliyor. Eksisi: reponun kodunu çalıştırıyor (rust-analyzer `build.rs` ve proc-macro'ları, Java'nınki Gradle betiklerini, tsserver projedeki eklentileri), hem de gerçek secret'ların durduğu tarafta. Her dil için toolchain ve kurulu bağımlılık istiyor.
- **B. tree-sitter.** Artısı: kod çalıştırmıyor, yarım dosyayı da okuyor. Eksisi: C kütüphanesi, cgo istiyor; binary `CGO_ENABLED=0` ile derleniyor (`Dockerfile`). Her dilin ayrı bir grameri var, hepsi gömülüp güncel tutulacak. cgo'suz yolu (WASM) denenmedi.
- **C. Olduğu gibi kalsın.** Yeni bir biçim görülünce kuralı ve testi ekleniyor.

**Durum:** Fikir kullanıcının: ileride düşünülebilir. Ne zaman bakılacağı kararlaştırılmadı.

**Öneri (onay bekliyor), ne zaman yeniden bakılsın:** aynı ölçümde kaçan yerlerden okununca test dışı secret çıkanlar 10'u geçerse (şimdi 0) ya da bilinen biçimde bulunanların oranı %95'in altına düşerse (şimdi %98,8). İki eşiği de ölçümü yapan seçti; başka sayı da olur.

---

## Küçük açık konular

Karar gerektiriyor ama seçenekleri dar. Hiçbiri bir senaryoyu tek başına engellemiyor.

- **Oturumda yazılan kod, git çıktısında:** çıktı dosyaların diliyle okunduktan sonra bir de düz metin olarak okunduğu için `git diff` içindeki `clock.local` hâlâ host adı sanılıyor, bilinen değer oluyor ve agent'ın yeni yazdığı dosyada da marker'a dönüyor (bir alarmla). A. Store'da olmayan değeri oturum sırasında da ad saymak; bedeli: ad olup olmadığına o an sandbox'taki kod karar verir. B. git çıktısında bir dosyanın satırını projeksiyonunun gösterdiği gibi göstermek: hangi satırın hangi dosyadan olduğu artık biliniyor (`history`), ikinci okumadan bu satırları çıkarmak kalıyor; bedeli: dosyada açık duran, yalnızca düz metin okumasının bulduğu değer git çıktısında da açık olur. C. Böyle kalsın.
- **Sandbox'ta docker** (37, 76-78, 112): daemon ve soket yok. Soketi vermek sandbox'ı host'a açar; sandbox içinde daemon privilege ister. Şu an: kapsam dışı.
- **HMAC imzası** (89): imza marker ile hesaplanıyor. SigV4'teki gibi bir yeniden imzalama kuralı yok; hangi header'ın hangi secret ile imzalandığı sağlayıcıya göre değişiyor.
- **SPDY:** reddediliyor. kubectl WebSocket'e düşüyor; eski istemciler çalışmıyor.
- **Sandbox'ta `aws eks update-kubeconfig`** (36): denenmedi. Host'ta üretilmiş kubeconfig mount edilince çalışıyor.
- **Meilisearch hex key kaçağı:** `"key":"<64 hex>"` biçimi. `complete`'te yeniden denenmedi; yakalamak false positive'i artırır.
- **Eskimiş doküman:** `docs/opencode.md` "Known limits" ve kubectl "Doesn't" maddeleri SigV4, JWT imzalama, exec plugin ve stand-in'ler için eski durumu anlatıyor.
- **Önbellek dizinlerinde dosya adı uyarısı:** `.gocache` gibi skip listesinde olmayan önbellek dizinleri launch'ta her dosya için bir uyarı basıyor (canlı denemede yüzlerce satır).
- **`.env`'de parola da olabilecek ayarlar:** gizli kalıyor. (a) Adı sır demeyen ya da yalnızca girişle ilgili bir ayarın altındaki kelimeler (`AUTH_ADMIN=sunshine`, `COOKIE_SAMESITE=strict`): ne adı ne biçimi paroladan ayırıyor; açmak ad listesi ister. (b) Altı ve daha çok basamaklı sayı (`604800`), kodda da değişiyor (D-64); açmak `internal/detect/setting.go`'da `maxNumber`. Bedeli 226 projenin env dosyalarında 16 ve 7 satır; (b) RuoYi-Vue3-FastAPI'yi açılışta durduruyor. Testlerde işaretli: `TestSettingsLeftHidden`, `TestSettingsInCode`.
- **Düz kelime parola, bulunduğu yerin dışında:** 2026-12-09 kararı gereği yalnızca bulunduğu yerde gizli (`docs/use-cases.md`). Sandbox başka bir çıktıda da okuyabiliyor: `kubectl exec -- env` (değeri proxy göndermediyse), kullanıcının sohbette alıntıladığı satır. A. Böyle kalsın. B. Cluster'daki komutların çıktısında bu kelimeler de eşleşsin; bedeli: log'daki sıradan kelimeler marker olur.
