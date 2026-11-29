//go:build windows

package cmd

import (
	"os"
	"path/filepath"
)

// replaceExecutable: Windows can't overwrite a running exe, but it can rename it (Feature #231).
func replaceExecutable(exe, tmp string) error { return replaceViaOld(exe, tmp) }

// RemoveStaleUpdate removes the swap file (.rivex.exe.update-old) a previous `rivex update` left;
// main calls it on every run.
func RemoveStaleUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	removeOldExecutable(exe)
}
