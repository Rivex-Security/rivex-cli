//go:build !windows

package cmd

import "os"

// replaceExecutable renames the new binary over the old one, atomically (Feature #231).
func replaceExecutable(exe, tmp string) error { return os.Rename(tmp, exe) }

// RemoveStaleUpdate does nothing outside Windows: the rename leaves no swap file behind.
func RemoveStaleUpdate() {}
