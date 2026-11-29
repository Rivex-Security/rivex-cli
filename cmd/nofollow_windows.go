//go:build windows

package cmd

// openNoFollow: Windows has no O_NOFOLLOW; the walk already skips symlinks (Feature #228).
const openNoFollow = 0
