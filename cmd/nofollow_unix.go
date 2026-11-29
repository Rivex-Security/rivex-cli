//go:build !windows

package cmd

import "syscall"

// openNoFollow makes os.OpenFile refuse a symlink (Feature #228).
const openNoFollow = syscall.O_NOFOLLOW
