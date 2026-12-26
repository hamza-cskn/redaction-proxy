package tools

import (
	"strings"
	"testing"
)

func TestDebian(t *testing.T) {
	const libraries, each = "the usual libraries | what there is of them", " | what there is of them"
	check(t, []found{
		{"laravelio/laravel.io, its database", tree{"composer.json": `{"require": {"php": "^8.2"}}`, "database/schema/mysql-schema.sql": ""}, "composer:2; the usual libraries | what there is of them"},
		{"HackSoftware/Django-Styleguide-Example", tree{"requirements/base.txt": "Django==5.2.8\npsycopg2==2.9.11\n"}, libraries},
		{"ready built", tree{"requirements.txt": "psycopg2-binary==2.9.11\n"}, ""},
		{"paperless-ngx/paperless-ngx", tree{"pyproject.toml": "[project]\nrequires-python = \">=3.11\"\ndependencies = [\n  \"ocrmypdf~=17.1\",\n  \"python-magic~=0.4.27\",\n]\n",
			"Dockerfile": "FROM ghcr.io/astral-sh/uv:0.13.10-python3.14-trixie-slim\nARG RUNTIME_PACKAGES=\"\\\n  # General utils\n  curl \\\n  gettext \\\n  qpdf \\\n  unpaper\"\nRUN apt-get update \\\n  && apt-get install --yes --quiet --no-install-recommends ${RUNTIME_PACKAGES}\n"},
			"gettext ghostscript libmagic1 qpdf tesseract-ocr unpaper" + each},
		// The lock file lists what SQLAlchemy could do with, not what it needs.
		{"an extra that nobody asked for", tree{"poetry.lock": "[[package]]\nname = \"sqlalchemy\"\n\n[package.extras]\nmysql = [\"mysqlclient (>=1.4.0)\"]\n", "uv.lock": ""},
			"poetry==2.5.3"},
		{"ultrajson/ultrajson", tree{"setup.py": "from setuptools import Extension, setup\nmodule1 = Extension(\n    \"ujson\",\n)\n"}, libraries},
		{"mastodon/mastodon", tree{"package.json": "{}", "requirements.txt": "", "Dockerfile": "RUN apt-get install -y --no-install-recommends \\\n    libidn11-dev \\\n    libpq-dev \\\n  ;\n"}, libraries + "; libidn-dev" + each},
		{"rust-lang/crates.io", tree{"package.json": "{}", ".github/workflows/ci.yml": "      - run: |\n          sudo apt-get update && sudo apt-get install -y postgresql-client-16\n"}, libraries},
		{"riverqueue/riverui", tree{"package.json": "{}", ".github/workflows/ci.yaml": "        run: createdb river_test\n"}, libraries},
		{"BurntSushi/ripgrep, itself", tree{"package.json": "{}", "README.md": "$ sudo apt-get install ripgrep\n"}, ""},
		{"valkey-io/valkey", tree{"Makefile": "", "README.md": "`sudo apt install tcl8.6 tclx`.\n"}, "tcl8.6 tclx8.4" + each},
		{"hexpm/hexpm", tree{"package.json": "{}", "priv/repo/structure.sql": "--\n-- PostgreSQL database dump\n--\n"}, libraries},
		{"a comment", tree{"requirements.txt": "# psycopg2 is too old\npsycopg[binary]==3.3 # as mysqlclient was\n"}, libraries}, // psycopg loads libpq
	})
}

func TestNative(t *testing.T) {
	check(t, []found{
		{"curl/trurl", tree{"CMakeLists.txt": "find_package(CURL 7.81.0 REQUIRED)\n"}, "the usual libraries | what there is of them; cmake ninja-build | what there is of them"},
		{"ccache/ccache", tree{"CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nset(CMAKE_CXX_STANDARD 20)\n", "cmake/Dependencies.cmake": "find_package(Fmt 8.0.0 MODULE REQUIRED)\nfind_package(Xxhash 0.8.0 MODULE REQUIRED)\n"},
			"gcc:14-bookworm; the usual libraries | what there is of them; cmake libfmt-dev libxxhash-dev ninja-build | what there is of them"},
		{"C++98", tree{"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 98)\n"}, "the usual libraries | what there is of them; cmake ninja-build | what there is of them"},
		{"Meson", tree{"meson.build": "project('x', 'cpp', default_options : ['cpp_std=c++20'])\ndependency('libuv')\n"},
			"gcc:14-bookworm; the usual libraries | what there is of them; libuv1-dev meson ninja-build | what there is of them"},
		{"memcached/memcached", tree{"configure.ac": "AC_INIT\nPKG_CHECK_MODULES([LIBEVENT], [libevent])\n"}, "the usual libraries | what there is of them; autoconf automake libevent-dev libtool | what there is of them"},
	})
}

func TestOthers(t *testing.T) {
	check(t, []found{
		{"Dart", tree{"pubspec.yaml": "name: x\nenvironment:\n  sdk: ^3.5.0\n"}, "dart:3"},
		{"Flutter", tree{"pubspec.yaml": "dependencies:\n  flutter:\n    sdk: flutter\n"}, "no Flutter"},
		{"Julia", tree{"Project.toml": "name = \"X\"\n"}, "julia:1-bookworm"},
		{"Erlang", tree{"rebar.config": ""}, "erlang:27-slim"},
		{"Swift", tree{"Package.swift": ""}, "no Swift"},
		{"Haskell", tree{"x.cabal": ""}, "cabal-install ghc haskell-stack | what there is of them"},
		{"a package for Deno as well", tree{"package.json": "{}", "deno.json": "{}"}, ""},
	})
}

// A package's name in a table is one of Debian's, and stands there once.
func TestPackageNames(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range asks {
		for name, packages := range a.t {
			for _, p := range packages {
				seen[p] = true
			}
			if name != strings.ReplaceAll(strings.ToLower(name), "_", "-") || len(packages) == 0 {
				t.Errorf("%q is never looked up", name)
			}
		}
	}
	for name, packages := range known {
		for _, p := range packages {
			seen[p] = true
		}
		if len(packages) == 0 || ofVersionRE.MatchString(name) {
			t.Errorf("%q is never looked up", name)
		}
	}
	for p := range seen {
		if strings.Trim(p, "abcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
			t.Errorf("%q", p)
		}
	}
}
