package web

import "embed"

// Assets is embedded so the Grant binary has no runtime template/static-file dependency.
//
//go:embed templates/*.html static/*.css static/*.js
var Assets embed.FS
