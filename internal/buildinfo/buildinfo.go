// Package buildinfo holds the version this binary was built as. Release
// images set it with -ldflags "-X grant/internal/buildinfo.Version=vX.Y.Z";
// any other build says "development".
package buildinfo

// Version is the release tag, such as v0.2.0.
var Version = "development"
