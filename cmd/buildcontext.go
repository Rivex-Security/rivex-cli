package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
)

// buildContextMaxBytes mirrors the API's BUILD_CONTEXT_MAX_BYTES (Feature #228).
const buildContextMaxBytes = 20 * 1024 * 1024

const mib = 1024 * 1024

// tooLargeError is returned by packBuildContext when the archive is over buildContextMaxBytes.
type tooLargeError struct{ size int64 }

func (e *tooLargeError) Error() string {
	return fmt.Sprintf("build context is %.1f MiB compressed, over the %d MiB limit", float64(e.size)/mib, buildContextMaxBytes/mib)
}

// cappedBuffer keeps the archive up to the limit, then only counts, so an oversized folder is
// measured without being held in memory.
type cappedBuffer struct {
	buf bytes.Buffer
	n   int64
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	if c.n <= buildContextMaxBytes {
		c.buf.Write(p)
	} else if c.buf.Len() > 0 {
		c.buf = bytes.Buffer{}
	}
	return len(p), nil
}

// readIgnore returns the .dockerignore patterns for a build: BuildKit's rule is
// <Dockerfile path>.dockerignore first, then DIR/.dockerignore.
func readIgnore(dir, dockerfilePath string) ([]string, error) {
	candidates := []string{filepath.Join(dir, ".dockerignore")}
	if dockerfilePath != "" && dockerfilePath != "-" {
		candidates = append([]string{dockerfilePath + ".dockerignore"}, candidates...)
	}
	for _, p := range candidates {
		f, err := os.Open(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		patterns, err := ignorefile.ReadAll(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Base(p), err)
		}
		return patterns, nil
	}
	return nil, nil
}

// keepDescending reports whether an excluded directory must still be walked: only when an exception
// ("!") pattern starts with that directory (Docker's prefix check).
func keepDescending(pm *patternmatcher.PatternMatcher, rel string) bool {
	if !pm.Exclusions() {
		return false
	}
	dirSlash := rel + "/"
	for _, p := range pm.Patterns() {
		if p.Exclusion() && strings.HasPrefix(p.String()+"/", dirSlash) {
			return true
		}
	}
	return false
}

// packBuildContext tars and gzips dir for build verification (Feature #228), honoring .dockerignore
// (see readIgnore) with Docker's matcher. It leaves out what the API refuses: a root Dockerfile (file or
// directory: the API writes the hardened one there), a root Dockerfile.dockerignore, .rivex/, symlinks
// that are absolute or leave dir, names with control characters, and anything but files, directories
// and symlinks. Returns the archive and its count of non-directory entries.
func packBuildContext(dir, dockerfilePath string) ([]byte, int, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, 0, err
	}
	if !st.IsDir() {
		return nil, 0, fmt.Errorf("%s is not a directory", dir)
	}
	patterns, err := readIgnore(dir, dockerfilePath)
	if err != nil {
		return nil, 0, err
	}
	pm, err := patternmatcher.New(patterns)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid .dockerignore: %w", err)
	}

	out := &cappedBuffer{}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	tw := tar.NewWriter(zw)
	files := 0
	parents := map[string]patternmatcher.MatchInfo{}
	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if rel == ".rivex" || rel == "Dockerfile" || rel == "Dockerfile.dockerignore" || hasControl(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		matched, info, err := pm.MatchesUsingParentResults(rel, parents[path.Dir(rel)])
		if err != nil {
			return err
		}
		if d.IsDir() {
			parents[rel] = info
			if matched {
				if !keepDescending(pm, rel) {
					return filepath.SkipDir
				}
				return nil // an exception pattern may bring back something below
			}
		} else if matched {
			return nil
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case fi.Mode().IsDir():
			return tw.WriteHeader(header(rel+"/", tar.TypeDir, fi, 0))
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			target = filepath.ToSlash(target)
			if !linkInside(rel, target) {
				return nil
			}
			h := header(rel, tar.TypeSymlink, fi, 0)
			h.Linkname = target
			files++
			return tw.WriteHeader(h)
		case fi.Mode().IsRegular():
			// O_NOFOLLOW + Stat on the open file: what we read is what we checked (no swap for a symlink).
			f, err := os.OpenFile(p, os.O_RDONLY|openNoFollow, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			ofi, err := f.Stat()
			if err != nil {
				return err
			}
			if !ofi.Mode().IsRegular() {
				return nil
			}
			if err := tw.WriteHeader(header(rel, tar.TypeReg, ofi, ofi.Size())); err != nil {
				return err
			}
			if _, err := io.CopyN(tw, f, ofi.Size()); err != nil {
				return err
			}
			files++
			return nil
		}
		return nil // sockets, devices, pipes
	})
	if walkErr != nil {
		return nil, 0, walkErr
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	if out.n > buildContextMaxBytes {
		return nil, 0, &tooLargeError{size: out.n}
	}
	return out.buf.Bytes(), files, nil
}

func header(name string, typ byte, fi fs.FileInfo, size int64) *tar.Header {
	perm := int64(fi.Mode().Perm())
	if runtime.GOOS == "windows" {
		perm = perm&0o755 | 0o111 // Windows has no exec bit: Docker's chmodTarEntry
	}
	return &tar.Header{Name: name, Typeflag: typ, Mode: perm, Size: size, ModTime: fi.ModTime(), Format: tar.FormatPAX}
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

// linkInside reports whether a symlink at rel with this target stays inside the context, by the
// API's rule: relative, ".." only at the start, never above the root.
func linkInside(rel, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || filepath.IsAbs(target) || hasControl(target) {
		return false
	}
	ups, seenName := 0, false
	for _, p := range strings.Split(target, "/") {
		switch p {
		case "", ".":
		case "..":
			if seenName {
				return false
			}
			ups++
		default:
			seenName = true
		}
	}
	return ups <= strings.Count(rel, "/")
}

// instructionAt is the logical instruction starting at line n (1-based): continuation lines joined,
// comment and blank lines inside it skipped, whitespace collapsed, cut to 80 characters.
// web/app/artifact-status.js does the same.
func instructionAt(df string, n int) string {
	lines := strings.Split(df, "\n")
	if n < 1 || n > len(lines) {
		return ""
	}
	var parts []string
	for i := n - 1; i < len(lines); i++ {
		l := strings.TrimSuffix(lines[i], "\r")
		if i > n-1 && (strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#")) {
			continue
		}
		t := strings.TrimRight(l, " \t\r\v\f")
		if !strings.HasSuffix(t, "\\") {
			parts = append(parts, l)
			break
		}
		parts = append(parts, strings.TrimSuffix(t, "\\"))
	}
	ins := strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
	if utf8.RuneCountInString(ins) > 80 {
		ins = string([]rune(ins)[:79]) + "…"
	}
	return ins
}

// contextLineText is the needs_build_context text after "Build verification: " (Feature #228).
func contextLineText(line *int, hardened string) string {
	const tail = " that weren't sent. To verify with them, run again with --build-context <project folder>, for example --build-context ."
	if line == nil || *line < 1 {
		return "not run — the Dockerfile copies project files" + tail
	}
	text := fmt.Sprintf("not run — line %d copies project files", *line)
	if ins := instructionAt(hardened, *line); ins != "" {
		text += " (" + ins + ")"
	}
	return text + tail
}
