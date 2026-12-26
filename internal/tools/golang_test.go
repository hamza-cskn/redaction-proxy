package tools

import "testing"

func TestGo(t *testing.T) {
	check(t, []found{
		{"learning-cloud-native-go/myapp", tree{"go.mod": "module myapp\n\ngo 1.27\n"}, "golang:1.27-alpine"},
		{"go-gitea/gitea", tree{"go.mod": "module gitea.dev\n\ngo 1.27\n\ntoolchain go1.27.5\n"}, "golang:1.27-alpine"},
		// Its .tool-versions was forgotten at 1.18.
		{"dhax/go-base", tree{"go.mod": "module github.com/dhax/go-base\n\ngo 1.26.0\n", ".tool-versions": "golang 1.18\ngolangci-lint 1.59.1",
			"Dockerfile": "FROM golang AS builder\n"}, "golang:1.26-alpine | golang:1.27-alpine"},
		// From before a go.mod named the Go to use.
		{"amitshekhariitbhu/go-backend-clean-architecture", tree{"go.mod": "module x\n\ngo 1.19\n"}, "golang:1.26-alpine | golang:1.27-alpine"},
		{"newer than this program", tree{"go.mod": "module x\n\ngo 1.31.2\n"}, "golang:1.31-alpine | golang:1.27-alpine"},
		{"the Dockerfile's", tree{"go.mod": "module x\n", "Dockerfile": "ARG GO_VERSION=1.25\nFROM --platform=$BUILDPLATFORM docker.io/library/golang:${GO_VERSION}-alpine3.25 AS build\n"},
			"golang:1.25-alpine | golang:1.27-alpine"},
		{"no version", tree{"go.mod": "module x\n"}, "golang:1.26-alpine | golang:1.27-alpine"},
		{"no go.mod", tree{"main.go": "package main\n"}, "golang:1.26-alpine | golang:1.27-alpine"},
		{"a workspace", tree{"go.work": "go 1.24.0\n\nuse ./api\n", "api/go.mod": "module api\n\ngo 1.25\n"}, "golang:1.25-alpine | golang:1.27-alpine"},
		{"a script beside a project", tree{"package.json": "{}", "tools/gen/main.go": "package main\n"}, ""},
	})
}
