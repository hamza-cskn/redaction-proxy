package tools

import (
	"iter"
	"regexp"
	"slices"
	"strings"
)

// apt is the command that installs packages of Debian's. A list of them that
// can't be loaded is a warning to apt, and the packages are missing then.
func apt(packages ...string) string {
	return "apt-get update --error-on=any && apt-get install -y --no-install-recommends " + strings.Join(packages, " ") + " && rm -rf /var/lib/apt/lists/*"
}

// aptEach installs those of them that can be: a package that this Debian lacks
// takes none of the others along. It says "no x" for each that it leaves out,
// and fails if that is all of them (Left).
func aptEach(packages ...string) string {
	return "apt-get update --error-on=any && have= && for p in " + strings.Join(packages, " ") +
		`; do if apt-get install -s "$p" > /dev/null 2>&1; then have="$have $p"; else echo "no $p"; fi; done && [ -n "$have" ]` +
		" && apt-get install -y --no-install-recommends $have && rm -rf /var/lib/apt/lists/*"
}

// table reads lines of "name other-name = package package": what each of the
// names asks for.
func table(s string) map[string][]string {
	t := map[string][]string{}
	for line := range strings.Lines(s) {
		names, packages, _ := strings.Cut(line, " = ")
		for _, name := range strings.Fields(names) {
			t[name] = strings.Fields(packages)
		}
	}
	return t
}

// usual are the libraries that most of those packages are built with that are
// built at all, and the databases' own clients. Who needs one of them gets
// all: together they are small, and one layer for every project.
var usual = strings.Fields(`libpq-dev default-libmysqlclient-dev libssl-dev libffi-dev libyaml-dev libcurl4-openssl-dev
	libsqlite3-dev zlib1g-dev pkg-config python3-dev postgresql-client default-mysql-client redis-tools sqlite3`)

// asks are the packages of the languages that need something of Debian's, to
// be built or to run, by the files that name them. What comes ready built, as
// most do, isn't here.
var asks = []struct {
	kinds []string
	t     map[string][]string
}{
	{[]string{"requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg"}, table(`
		psycopg2 psycopg psycopg-c = libpq-dev
		mysqlclient = default-libmysqlclient-dev
		pycurl = libcurl4-openssl-dev libssl-dev
		python-ldap = libldap-dev libsasl2-dev
		xmlsec python3-saml = libxmlsec1-dev libxml2-dev
		pysaml2 djangosaml2 = xmlsec1
		pyodbc = unixodbc-dev
		pygraphviz = graphviz libgraphviz-dev
		graphviz pydot = graphviz
		python-magic = libmagic1
		weasyprint = libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0
		cairosvg cairocffi = libcairo2
		pycairo = libcairo2-dev
		sounddevice = libportaudio2
		pyaudio = portaudio19-dev
		opencv-python opencv-contrib-python = libgl1 libglib2.0-0
		pdf2image = poppler-utils
		pytesseract = tesseract-ocr
		ocrmypdf = tesseract-ocr ghostscript unpaper
		pydub ffmpeg-python moviepy openai-whisper = ffmpeg
		pyzbar = libzbar0
		pylibmc = libmemcached-dev
		gssapi pykerberos = libkrb5-dev
		dbus-python = libdbus-1-dev libglib2.0-dev`)},
	{[]string{"setup.py"}, table(`
		extension cythonize cffi-modules = python3-dev`)},
	{[]string{"Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"}, table(`
		pg sequel-pg = libpq-dev
		mysql2 = default-libmysqlclient-dev
		sqlite3 = libsqlite3-dev
		curb typhoeus ethon = libcurl4-openssl-dev
		ruby-vips image-processing = libvips42
		mini-magick = imagemagick
		rmagick = libmagickwand-dev
		charlock-holmes = libicu-dev
		idn-ruby = libidn-dev
		tiny-tds = freetds-dev
		ruby-filemagic = libmagic-dev
		rugged = cmake pkg-config libssl-dev
		gpgme = libgpgme-dev
		mimemagic = shared-mime-info
		streamio-ffmpeg = ffmpeg`)},
	{[]string{"Cargo.lock"}, table(`
		openssl-sys = libssl-dev pkg-config
		pq-sys = libpq-dev
		mysqlclient-sys = default-libmysqlclient-dev
		libsqlite3-sys = libsqlite3-dev
		prost-build protobuf-codegen = protobuf-compiler
		cmake = cmake
		odbc-sys = unixodbc-dev
		libdbus-sys = libdbus-1-dev
		alsa-sys = libasound2-dev
		libudev-sys = libudev-dev
		libusb1-sys hidapi = libusb-1.0-0-dev libudev-dev
		yeslogic-fontconfig-sys fontconfig-sys = libfontconfig1-dev
		gtk-sys = libgtk-3-dev
		gtk4-sys = libgtk-4-dev
		webkit2gtk-sys = libwebkit2gtk-4.1-dev librsvg2-dev
		sdl2-sys = libsdl2-dev
		libgssapi-sys = libkrb5-dev libclang-dev
		pam-sys = libpam0g-dev
		libseccomp-sys = libseccomp-dev`)},
	{[]string{"cargo config"}, table(`
		clang = clang
		lld = clang lld
		mold = clang mold`)},
	{[]string{"go.mod"}, table(`
		github.com/google/gopacket github.com/gopacket/gopacket = libpcap-dev
		github.com/h2non/bimg github.com/davidbyttow/govips/v2 = libvips-dev
		gopkg.in/gographics/imagick.v3 = libmagickwand-dev
		github.com/pebbe/zmq4 = libzmq3-dev
		fyne.io/fyne/v2 github.com/hajimehoshi/ebiten/v2 = libgl1-mesa-dev xorg-dev libasound2-dev`)},
	{[]string{"package.json"}, table(`
		pg-native libpq = libpq-dev
		fluent-ffmpeg = ffmpeg
		gm = graphicsmagick
		kerberos = libkrb5-dev
		node-hid usb = libusb-1.0-0-dev libudev-dev`)},
	{[]string{"*.csproj", "Directory.Packages.props"}, table(`
		skiasharp = libfontconfig1
		system.drawing.common = libgdiplus libfontconfig1`)},
	// What a build of C or C++ looks for, by CMake's name and pkg-config's.
	{[]string{"CMakeLists.txt", "*.cmake", "meson.build", "configure.ac", "configure.in"}, table(`
		openssl libssl libcrypto = libssl-dev
		zlib = zlib1g-dev
		curl libcurl = libcurl4-openssl-dev
		postgresql libpq = libpq-dev
		mysql mariadb libmariadb = default-libmysqlclient-dev
		sqlite3 = libsqlite3-dev
		libevent = libevent-dev
		libuv = libuv1-dev
		libxml2 libxml-2.0 = libxml2-dev
		jsoncpp = libjsoncpp-dev
		uuid = uuid-dev
		brotli libbrotlienc = libbrotli-dev
		zstd libzstd = libzstd-dev
		lz4 liblz4 = liblz4-dev
		xxhash libxxhash = libxxhash-dev
		fmt = libfmt-dev
		spdlog = libspdlog-dev
		nlohmann-json = nlohmann-json3-dev
		yaml-cpp = libyaml-cpp-dev
		eigen3 = libeigen3-dev
		boost = libboost-dev
		protobuf = protobuf-compiler libprotobuf-dev
		gtest googletest = libgtest-dev
		doctest = doctest-dev
		catch2 = catch2
		benchmark = libbenchmark-dev
		sdl2 = libsdl2-dev
		glfw3 = libglfw3-dev
		glew = libglew-dev
		png libpng = libpng-dev
		jpeg libjpeg = libjpeg-dev
		freetype freetype2 = libfreetype-dev
		qt5 = qtbase5-dev
		qt6 = qt6-base-dev
		pcap libpcap = libpcap-dev
		glib-2.0 = libglib2.0-dev
		systemd libsystemd = libsystemd-dev`)},
	// GitHub's machines have these commands, so nothing there installs them.
	{[]string{"workflow", "Makefile", "package.json"}, table(`
		psql createdb dropdb pg-dump pg-restore = postgresql-client
		mysqldump = default-mysql-client
		protoc = protobuf-compiler`)},
	{[]string{"Makefile"}, table(`
		gpg = gnupg`)}, // a workflow signs a release with it
}

// known are the packages that are taken over from "apt-get install" in the
// project's own Dockerfiles, workflows and READMEs: its people know best what
// it needs.
// Not all that stands there is for the project: what the base has, what
// belongs to the building of releases, and compilers for other machines aren't
// here. Behind "=" is this Debian's name for one that another Debian, Ubuntu
// or Alpine calls otherwise.
var known = table(`
	libpq-dev libpq5 postgresql-server-dev = libpq-dev
	default-libmysqlclient-dev libmysqlclient-dev libmariadb-dev libmariadb-dev-compat = default-libmysqlclient-dev
	libssl-dev = libssl-dev
	libffi-dev = libffi-dev
	libyaml-dev = libyaml-dev
	libcurl4-openssl-dev = libcurl4-openssl-dev
	libsqlite3-dev = libsqlite3-dev
	zlib1g-dev libz-dev = zlib1g-dev
	pkg-config pkgconf = pkg-config
	python3-dev = python3-dev
	libxml2-dev = libxml2-dev
	libxslt1-dev libxslt-dev = libxslt1-dev
	libicu-dev = libicu-dev
	libidn-dev libidn11-dev = libidn-dev
	libldap-dev libldap2-dev = libldap-dev
	libsasl2-dev = libsasl2-dev
	libkrb5-dev = libkrb5-dev
	libxmlsec1-dev = libxmlsec1-dev
	libgmp-dev = libgmp-dev
	libevent-dev = libevent-dev
	libuv1-dev = libuv1-dev
	libc-ares-dev = libc-ares-dev
	libhiredis-dev = libhiredis-dev
	libmemcached-dev = libmemcached-dev
	librdkafka-dev = librdkafka-dev
	libzmq3-dev = libzmq3-dev
	libjsoncpp-dev = libjsoncpp-dev
	uuid-dev = uuid-dev
	libbrotli-dev = libbrotli-dev
	libzstd-dev = libzstd-dev
	liblz4-dev = liblz4-dev
	libsnappy-dev = libsnappy-dev
	liblzma-dev = liblzma-dev
	libbz2-dev = libbz2-dev
	libxxhash-dev = libxxhash-dev
	libfmt-dev = libfmt-dev
	libspdlog-dev = libspdlog-dev
	libgtest-dev = libgtest-dev
	doctest-dev = doctest-dev
	libboost-all-dev = libboost-all-dev
	libseccomp-dev = libseccomp-dev
	libpam0g-dev libpam-dev = libpam0g-dev
	libsystemd-dev = libsystemd-dev
	libudev-dev = libudev-dev
	libusb-1.0-0-dev = libusb-1.0-0-dev
	libdbus-1-dev = libdbus-1-dev
	libpcap-dev = libpcap-dev
	unixodbc-dev unixodbc = unixodbc-dev
	freetds-dev = freetds-dev
	libmagic1 libmagic1t64 = libmagic1
	libmagic-dev = libmagic-dev
	libvips libvips42 libvips42t64 = libvips42
	libvips-dev = libvips-dev
	libmagickwand-dev = libmagickwand-dev
	libjpeg-dev libjpeg62-turbo-dev libjpeg-turbo8-dev = libjpeg-dev
	libpng-dev = libpng-dev
	libwebp-dev = libwebp-dev
	libtiff-dev libtiff5-dev = libtiff-dev
	libfreetype-dev libfreetype6-dev = libfreetype-dev
	libheif-dev = libheif-dev
	libcairo2-dev = libcairo2-dev
	libpango1.0-dev = libpango1.0-dev
	libfontconfig1 = libfontconfig1
	libfontconfig1-dev = libfontconfig1-dev
	fontconfig = fontconfig
	libgdiplus = libgdiplus
	libarchive-dev = libarchive-dev
	libgeos-dev = libgeos-dev
	libproj-dev = libproj-dev
	libsndfile1 = libsndfile1
	libportaudio2 libportaudio2t64 = libportaudio2
	portaudio19-dev = portaudio19-dev
	libasound2-dev = libasound2-dev
	libsqlite3-mod-spatialite = libsqlite3-mod-spatialite
	cmake = cmake
	meson = meson ninja-build
	ninja-build = ninja-build
	autoconf = autoconf
	automake = automake
	libtool = libtool
	bison = bison
	flex = flex
	nasm = nasm
	swig = swig
	gperf = gperf
	clang = clang
	lld = lld
	mold = mold
	protobuf-compiler = protobuf-compiler
	gettext = gettext
	postgresql-client = postgresql-client
	postgresql = postgresql
	default-mysql-client mysql-client mariadb-client = default-mysql-client
	redis-server redis = redis-server
	redis-tools = redis-tools
	memcached = memcached
	sqlite3 = sqlite3
	ffmpeg = ffmpeg
	imagemagick = imagemagick
	graphicsmagick = graphicsmagick
	graphviz = graphviz
	ghostscript = ghostscript
	poppler-utils = poppler-utils
	librsvg2-bin = librsvg2-bin
	tesseract-ocr = tesseract-ocr
	unpaper = unpaper
	qpdf = qpdf
	pandoc = pandoc
	inotify-tools = inotify-tools
	age = age
	rsync = rsync
	socat = socat
	tcl tcl8.6 = tcl8.6
	tclx tclx8.4 = tclx8.4
	elfutils = elfutils
	valgrind = valgrind
	shellcheck = shellcheck`)

// native are the build tools of C and C++ and of languages that Debian has
// itself, by the file in the root that they read.
var native = table(`
	CMakeLists.txt = cmake ninja-build pkg-config
	meson.build = meson ninja-build pkg-config
	configure.ac configure.in = autoconf automake libtool pkg-config
	cpanfile Makefile.PL Build.PL = cpanminus
	*.cabal cabal.project stack.yaml = ghc cabal-install haskell-stack
	dune-project = ocaml ocaml-dune opam
	renv.lock = r-base-dev
	project.clj = leiningen`)

// debian are the packages of Debian's that the project's own ones need: first
// the usual ones, then what else it asks for.
func debian(p *project) []Need {
	want := map[string]bool{}
	take := func(packages []string) {
		for _, name := range packages {
			want[name] = true
		}
	}
	for _, a := range asks {
		for _, f := range p.all(a.kinds...) {
			for w := range f.names() {
				take(a.t[w])
			}
		}
	}
	for name := range p.installed() {
		// postgresql-client-17: there is one of each here.
		take(known[ofVersionRE.ReplaceAllString(name, "")])
	}
	for _, f := range p.files {
		if f.depth == 0 {
			take(native[f.kind])
		}
	}
	if p.has("structure.sql") { // Rails, Ecto and Laravel load it with the database's client
		take(usual)
	}
	var ns []Need
	if slices.ContainsFunc(usual, func(name string) bool { return want[name] }) {
		n := Need{MB: 30}
		n.try(systemLibraries, "RUN "+apt(usual...))
		n.try(systemLibraries, "RUN "+aptEach(usual...))
		ns = append(ns, n)
	}
	var more []string
	for name := range want {
		if !slices.Contains(usual, name) {
			more = append(more, name)
		}
	}
	if more != nil {
		slices.Sort(more)
		n := Need{MB: 40}
		n.try(systemLibraries, "RUN "+apt(more...))
		n.try(systemLibraries, "RUN "+aptEach(more...))
		ns = append(ns, n)
	}
	return ns
}

const systemLibraries = "some system libraries"

var (
	// noteRE is a comment in most of these files; the others have none that
	// begins so.
	noteRE = regexp.MustCompile(`(?m)(?:^|\s)#.*$`)
	// lockedRE is a package in a lock file in TOML. What else is named there
	// can be an extra that nobody asked for.
	lockedRE = regexp.MustCompile(`(?m)^name = "[^"\n]*"`)
)

// names are the words of a file that can be a package's name, in small
// letters and with - for _: Python and Ruby take the one for the other.
func (f file) names() iter.Seq[string] {
	text := noteRE.ReplaceAllString(f.text, "\n")
	switch f.kind {
	case "poetry.lock", "uv.lock", "pdm.lock", "Cargo.lock":
		text = strings.Join(lockedRE.FindAllString(f.text, -1), "\n")
	}
	return func(yield func(string) bool) {
		for w := range strings.FieldsFuncSeq(text, func(c rune) bool { return !partOfName(c) }) {
			if len(w) <= 50 && !yield(strings.ReplaceAll(strings.ToLower(w), "_", "-")) {
				return
			}
		}
	}
}

var ofVersionRE = regexp.MustCompile(`-(?:\d+|\$\{?\w+\}?|all)$`)

func partOfName(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/'
}
