package tools

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

var (
	phpImageRE     = regexp.MustCompile(`^php:(?:\d+-)?(\d+\.\d+)`)
	frankenImageRE = regexp.MustCompile(`^frankenphp:.*php(\d+\.\d+)`)
	// phpExtRE are the extensions of setup-php in a workflow, and of a
	// Dockerfile's commands for them.
	phpExtRE = regexp.MustCompile(`(?m)(?:^\s*extensions:|docker-php-ext-(?:install|enable)|install-php-extensions|pecl install)((?:\\\n|[^\n;&|])*)`)
)

// phpDebian is Debian's own PHP: a tenth of the image's, with every extension
// ready. The others are compiled in the image, and get theirs here.
var (
	phpDebian = ver(8, 2)
	phpKnown  = []version{phpDebian, ver(8, 3), ver(8, 4), ver(8, 5), ver(8, 6), ver(8, 1)}
)

const phpExtensions = "PHP extensions"

// phpMore is how an extension comes that not every PHP gets: Debian's package,
// and what the image needs for it. No package: Debian's PHP has it.
var phpMore = []struct {
	name, debian string
	pecl         bool // from PHP's own collection, not its source
	libs         []string
}{
	{"apcu", "php-apcu", true, nil},
	{"redis", "php-redis", true, nil},
	{"igbinary", "php-igbinary", true, nil},
	{"xdebug", "php-xdebug", true, nil},
	{"pcov", "php-pcov", true, nil},
	{"ast", "php-ast", true, nil},
	{"mongodb", "php-mongodb", true, []string{"libssl-dev"}},
	{"imagick", "php-imagick", true, []string{"libmagickwand-dev"}},
	{"memcached", "php-memcached", true, []string{"libmemcached-dev", "zlib1g-dev", "libssl-dev"}},
	{"amqp", "php-amqp", true, []string{"librabbitmq-dev"}},
	{"yaml", "php-yaml", true, []string{"libyaml-dev"}},
	{"uuid", "php-uuid", true, []string{"uuid-dev"}},
	{"soap", "php8.2-soap", false, []string{"libxml2-dev"}},
	{"xsl", "php8.2-xsl", false, []string{"libxslt1-dev"}},
	{"gmp", "php8.2-gmp", false, []string{"libgmp-dev"}},
	{"ldap", "php8.2-ldap", false, []string{"libldap-dev"}},
	{"bz2", "php8.2-bz2", false, []string{"libbz2-dev"}},
	{"tidy", "php8.2-tidy", false, []string{"libtidy-dev"}},
	{"sockets", "", false, nil},
	{"calendar", "", false, nil},
	{"gettext", "", false, nil},
	{"ftp", "", false, []string{"libssl-dev"}},
	{"ffi", "", false, []string{"libffi-dev"}},
	{"shmop", "", false, nil},
	{"sysvmsg", "", false, nil},
	{"sysvsem", "", false, nil},
	{"sysvshm", "", false, nil},
}

// php is the lowest PHP that composer.json and the packages in composer.lock
// allow, unless the project's Dockerfile runs on another one of those.
func php(p *project) []Need {
	pins := append(p.pinned("php"), p.versionFiles(".php-version")...)
	if !p.has("composer.json") && !p.codeAlone(".php") && len(pins) == 0 {
		return nil
	}
	allowed, extensions := p.composer()
	for _, f := range p.all("workflow", "Dockerfile") {
		for _, m := range phpExtRE.FindAllStringSubmatch(f.text, -1) {
			for w := range strings.FieldsFuncSeq(m[1], func(c rune) bool { return !partOfName(c) }) {
				// Those two measure the tests, and slow down all else.
				if w = strings.ToLower(w); w != "xdebug" && w != "pcov" {
					extensions[w] = true
				}
			}
		}
	}
	want := phpDebian
	fits := func(v version) bool { return slices.Contains(phpKnown, v) && allAllow(allowed, v) }
	named := versionsOf(append(pins, p.inBase(phpImageRE, frankenImageRE)...))
	if i := slices.IndexFunc(named, func(v version) bool { return fits(v.short(2)) }); i >= 0 {
		want = named[i].short(2)
	} else if i := slices.IndexFunc(phpKnown, fits); i >= 0 {
		want = phpKnown[i]
	} else if len(allowed) > 0 { // they contradict each other: the project's own counts
		if i := slices.IndexFunc(phpKnown, func(v version) bool { return allowed[0].allow(v.newest()) }); i >= 0 {
			want = phpKnown[i]
		}
	}
	n, more := Need{MB: 100, of: "php"}, Need{MB: 10, of: "php"}
	if want == phpDebian {
		n.try("PHP 8.2", phpComposer, "ENV PATH=$PATH:"+phpBin,
			"RUN "+apt("php8.2-cli", "php8.2-xml", "php8.2-mbstring", "php8.2-curl", "php8.2-zip", "php8.2-intl", "php8.2-gd",
				"php8.2-bcmath", "php8.2-mysql", "php8.2-pgsql", "php8.2-sqlite3")+" && php --version && composer --version")
		var packages []string
		for _, e := range phpMore {
			if extensions[e.name] && e.debian != "" {
				packages = append(packages, e.debian)
			}
		}
		if packages != nil {
			more.tryApt(phpExtensions, packages)
		}
	} else {
		n.MB = 300
		n.tryPHPImage(want)
		more.tryCompiled(extensions)
	}
	if more.Tries == nil {
		return []Need{n}
	}
	return []Need{n, more}
}

const (
	phpBin      = home + "/.config/composer/vendor/bin"
	phpComposer = "COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer"
)

// tryPHPImage brings PHP from its image, and what most projects want of its
// extensions.
func (n *Need) tryPHPImage(v version) {
	image := "php:" + v.String() + "-cli-bookworm"
	n.try("PHP "+v.String(),
		"COPY --from="+image+" /usr/local /usr/local",
		"COPY --from="+image+" /usr/src/php.tar.xz /usr/src/php.tar.xz",
		phpComposer,
		"ENV PHP_INI_DIR=/usr/local/etc/php PATH=$PATH:"+phpBin,
		"RUN "+apt("libargon2-1", "libcurl4", "libonig5", "libreadline8", "libsodium23", "libsqlite3-0", "libxml2",
			"autoconf", "pkgconf", "re2c", "libicu-dev", "libzip-dev", "libpng-dev", "libjpeg62-turbo-dev", "libwebp-dev", "libfreetype-dev", "libpq-dev")+
			" && docker-php-ext-configure gd --with-jpeg --with-webp --with-freetype"+
			` && docker-php-ext-install -j"$(nproc)" pdo_mysql mysqli pdo_pgsql pgsql intl zip gd bcmath exif pcntl`+
			// What the image leaves to its user: errors go to a log, and
			// composer needs more than the 128 MB a page may have.
			" && cp /usr/local/etc/php/php.ini-production /usr/local/etc/php/php.ini && echo memory_limit=-1 > /usr/local/etc/php/conf.d/zz-cli.ini"+
			" && php --version && composer --version")
}

// tryCompiled compiles the other extensions that are asked for, for the
// image's PHP.
func (n *Need) tryCompiled(extensions map[string]bool) {
	var libs, source, pecl, do []string
	for _, e := range phpMore {
		if !extensions[e.name] {
			continue
		}
		libs = append(libs, e.libs...)
		if e.pecl {
			pecl = append(pecl, e.name)
		} else {
			source = append(source, e.name)
		}
	}
	if libs != nil {
		slices.Sort(libs)
		do = append(do, apt(slices.Compact(libs)...))
	}
	if source != nil {
		do = append(do, "for e in "+strings.Join(source, " ")+`; do if docker-php-ext-install -j"$(nproc)" $e; then n=1; else echo "no $e"; fi; done`)
	}
	if pecl != nil {
		// It asks about options: an empty line takes what it proposes.
		do = append(do, "for e in "+strings.Join(pecl, " ")+`; do if yes '' | pecl install $e && docker-php-ext-enable $e; then n=1; else echo "no $e"; fi; done`)
	}
	if do != nil {
		// Not each of them is ready for the newest PHP. One that fails
		// takes none of the others along (Left).
		n.try(phpExtensions, "RUN n=0 && "+strings.Join(do, " && ")+" && [ $n = 1 ] && php --version")
	}
}

// composer are the versions of PHP that the project and its packages allow,
// the nearest to the root first, and the extensions they ask for.
func (p *project) composer() (allowed []limits, extensions map[string]bool) {
	extensions = map[string]bool{}
	take := func(require map[string]string) {
		if r := require["php"]; r != "" {
			allowed = append(allowed, parseLimits(r, composer))
		}
		for name := range require {
			if e, ok := strings.CutPrefix(name, "ext-"); ok {
				extensions[strings.ToLower(e)] = true
			}
		}
	}
	type manifest struct {
		Require map[string]string `json:"require"`
		Dev     map[string]string `json:"require-dev"`
	}
	for _, f := range p.all("composer.json", "composer.lock") {
		// PHP writes an empty object as []: what doesn't fit is left out.
		if f.kind == "composer.json" {
			var m manifest
			json.Unmarshal([]byte(f.text), &m)
			take(m.Require)
			take(m.Dev)
			continue
		}
		var lock struct {
			Packages []manifest `json:"packages"`
			Dev      []manifest `json:"packages-dev"`
		}
		json.Unmarshal([]byte(f.text), &lock)
		for _, m := range append(lock.Packages, lock.Dev...) {
			take(m.Require)
		}
	}
	return allowed, extensions
}
