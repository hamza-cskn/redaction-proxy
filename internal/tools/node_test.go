package tools

import "testing"

func TestNode(t *testing.T) {
	npm := func(json string, more ...string) tree {
		files := tree{"package.json": json, "package-lock.json": "{}"}
		for i := 0; i < len(more); i += 2 {
			files[more[i]] = more[i+1]
		}
		return files
	}
	check(t, []found{
		{"outreachy/website", npm(`{"engines": {"node": "18.x", "npm": "9.x"}}`), "node:18-slim"},
		{"epicweb-dev/epic-stack", npm(`{"engines": {"node": "^22.18.0"}}`), "node:22-slim"},
		{"notiz-dev/nestjs-prisma-starter", npm(`{}`, ".node-version", "18.16.1"), "node:18-slim"},
		{"testjavascript/nodejs-integration-tests-best-practices", npm(`{}`, ".nvmrc", "22.11"), "node:22-slim"},
		{"bchavez/Bogus", tree{"Source/Builder/package.json": `{"volta": {"node": "12.18.1"}}`}, "node:12-slim"},
		// The pin was forgotten: 14 is no longer allowed. The base's 24 is.
		{"DjangoGirls/djangogirls", npm(`{"engines": {"node": ">=20"}}`, ".nvmrc", "14.17"), ""},
		// The base's does for them too, by their own word.
		{"mastodon/mastodon", npm(`{"engines": {"node": ">=24"}}`, ".nvmrc", "26.15"), ""},
		{"outline/outline", npm(`{"engines": {"node": ">=22.23.5 <23 || >=24.22.3 <25 || >=26.15.1 <27"}}`, ".nvmrc", "26"), ""},
		// The base's 24.22 is just too old.
		{"jhipster/jhipster-sample-app", npm(`{"engines": {"node": ">=24.23.0"}}`), "node:24-slim"},
		{"semantic-release/semantic-release", npm(`{"engines": {"node": ">=26.13"}}`), "node:26-slim"},
		// An old build: 16 has the OpenSSL it wants.
		{"an old pin that is allowed", npm(`{"engines": {"node": ">=12"}}`, ".nvmrc", "lts/gallium"), "node:16-slim"},
		{"the latest", npm(`{}`, ".nvmrc", "lts/*"), ""},
		{"pypi/warehouse", npm(`{}`, "Dockerfile", "FROM node:26.13.1-trixie AS static-deps\n"), "node:26-slim"},
		{"dani-garcia/vaultwarden, the image of a test", npm(`{}`, "playwright/compose/runner/Dockerfile", "FROM docker.io/library/node:26-trixie-slim\n"), ""},
		{"a Dockerfile with 20", npm(`{}`, "Dockerfile", "FROM node:20-alpine\n"), ""},
	})
}

func TestNodeTools(t *testing.T) {
	check(t, []found{
		// Corepack, in the base, brings the one that is named.
		{"vercel/ai-chatbot", tree{"package.json": `{"packageManager": "pnpm@12.17.0"}`, "pnpm-lock.yaml": "---\nlockfileVersion: '9.0'\n"}, ""},
		{"mastodon/mastodon", tree{"package.json": `{"packageManager": "yarn@4.19.0"}`, "yarn.lock": "", ".yarnrc.yml": "nodeLinker: node-modules\n"}, ""},
		{"thechangelog/changelog.com, yarn 1", tree{"assets/package.json": `{}`, "assets/yarn.lock": "# yarn lockfile v1\n"}, ""},
		// None is named: what wrote the lock file, or the last that reads it.
		{"typicode/json-server", tree{"package.json": `{"engines": {"node": ">=22.12.0"}}`, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, "pnpm@10.34.10"},
		{"authelia/authelia", tree{"web/package.json": `{"engines": {"node": ">=22.22.0", "pnpm": "12"}}`, "web/pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, "pnpm@12.30.1"},
		{"shadcn-ui/taxonomy", tree{"package.json": `{}`, ".nvmrc": "v16.18.0", "pnpm-lock.yaml": "lockfileVersion: '6.0'\n"}, "node:16-slim; pnpm@8.15.9"},
		{"pnpm 7", tree{"package.json": `{}`, "pnpm-lock.yaml": "lockfileVersion: 5.4\n"}, "pnpm@7.33.7"},
		{"Yarn 4 without its name", tree{"package.json": `{}`, "yarn.lock": "# This file is generated\n\n__metadata:\n  version: 8\n"}, "@yarnpkg/cli-dist@4.19.0"},
		// Corepack needs a newer Node than this one.
		{"sveltejs/realworld", tree{"package.json": `{"packageManager": "pnpm@10.20.0"}`, ".nvmrc": "20", "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, "node:20-slim; pnpm@10.20.0"},
		{"graphile/starter", tree{"package.json": `{"packageManager": "yarn@3.4.1"}`, "yarn.lock": "\n__metadata:\n", ".yarnrc.yml": "yarnPath: .yarn/releases/yarn-3.4.1.cjs\n", "Dockerfile": "FROM node:16-bullseye\n"},
			"node:16-slim; yarn@1.22.22"},
		{"monicahq/monica", tree{"package.json": `{"packageManager": "bun@1.4.5"}`, "bun.lock": ""}, "bun@1.4.5"},
		{"fastapi/full-stack-fastapi-template", tree{"package.json": `{}`, "bun.lock": ""}, "bun@1.5.0"},
		{"both lock files", tree{"package.json": `{}`, "package-lock.json": "{}", "bun.lockb": ""}, ""},
		{"a package of a workspace", tree{"package.json": `{"packageManager": "pnpm@10.29.3"}`, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n", "packages/a/package.json": `{}`}, ""},
	})
}
