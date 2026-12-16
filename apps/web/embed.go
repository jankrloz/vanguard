package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var WebDist embed.FS

func StaticFS() (fs.FS, error) {
	return fs.Sub(WebDist, "dist")
}
