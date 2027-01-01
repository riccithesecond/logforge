//go:build !embedui

// Package web carries the built React UI. Without the embedui build tag
// (tests, go vet, dev) nothing is embedded and the server falls back to
// serving web/dist from disk, so the Go toolchain never depends on a prior
// npm build.
package web

import "io/fs"

// FS returns nil: no UI is embedded in this build.
func FS() fs.FS { return nil }
