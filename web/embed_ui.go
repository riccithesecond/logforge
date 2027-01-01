//go:build embedui

// Package web carries the built React UI. With the embedui build tag the
// Vite output in web/dist is compiled into the binary, so a release is a
// single self-contained executable that works offline.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the embedded UI rooted at dist/.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	return sub
}
