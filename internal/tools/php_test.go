package tools

import (
	"strings"
	"testing"
)

func TestPHP(t *testing.T) {
	const debian = "composer:2"
	image := func(v string) string { return "php:" + v + "-cli-bookworm composer:2" }
	check(t, []found{
		{"slimphp/Slim-Skeleton", tree{"composer.json": `{"require": {"php": "^7.4 || ^8.0", "ext-json": "*"}}`}, debian},
		{"codeigniter4/CodeIgniter4", tree{"composer.json": `{"require": {"php": "^8.2", "ext-intl": "*", "ext-mbstring": "*"}}`}, debian},
		{"symfony/demo", tree{"composer.json": `{"require": {"php": ">=8.4.1", "ext-ctype": "*"}}`}, image("8.4")},
		{"filamentphp/demo", tree{"composer.json": `{"require": {"php": "^8.4"}}`}, image("8.4")},
		// The packages in the lock file ask for more than the project.
		{"laravel/laravel, after an update", tree{"composer.json": `{"require": {"php": "^8.3"}}`,
			"composer.lock": `{"packages": [{"name": "symfony/clock", "require": {"php": ">=8.4.1"}}], "packages-dev": [], "platform-dev": []}`}, image("8.4")},
		{"the Dockerfile's", tree{"composer.json": `{"require": {"php": "^8.2"}}`, "Dockerfile": "FROM php:8.3-fpm-alpine\n"}, image("8.3")},
		{"a Dockerfile that was forgotten", tree{"composer.json": `{"require": {"php": "^8.5"}}`, "Dockerfile": "FROM php:8.1-apache\n"}, image("8.5")},
		{"no composer", tree{"index.php": "<?php\n"}, debian},
	})
}

func TestPHPExtensions(t *testing.T) {
	for _, c := range []struct {
		name  string
		files tree
		want  string
	}{
		{"composer/packagist", tree{"composer.json": `{"require": {"php": "^8.4", "ext-apcu": "*"}}`}, "for e in apcu; do if yes '' | pecl install $e"},
		{"api-platform/demo", tree{"composer.json": `{"require": {"php": ">=8.5"}}`, "api/Dockerfile": "FROM dunglas/frankenphp:1-php8.5\nRUN set -eux; \\\n\tinstall-php-extensions \\\n\t\t@composer \\\n\t\tapcu \\\n\t\tintl \\\n\t; \nRUN install-php-extensions xdebug\n"},
			"for e in apcu; do if yes '' | pecl install $e"},
		{"pinkary-project/pinkary.com", tree{"composer.json": `{"require": {"php": "^8.5"}}`, ".github/workflows/tests.yml": "        with:\n          extensions: json, dom, curl, zip, imagick, intl\n"},
			"libmagickwand-dev"},
		{"Debian's", tree{"composer.json": `{"require": {"php": "^8.2", "ext-redis": "*"}}`}, "php-redis"},
	} {
		ns := find(c.files.fs())
		if len(ns) != 2 {
			t.Errorf("%s: %s", c.name, brief(ns))
			continue
		}
		if got := strings.Join(ns[1].Tries[0].Lines, "\n"); !strings.Contains(got, c.want) || strings.Contains(got, "xdebug") {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}
