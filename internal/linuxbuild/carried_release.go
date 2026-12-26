//go:build release && !linux

package linuxbuild

import _ "embed"

//go:embed redactproxy-linux
var carried string
