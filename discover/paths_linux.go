// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

// Open flags ruled in plan section 1.4a. O_DIRECTORY makes a FIFO or device
// in directory position fail at once with ENOTDIR; O_NONBLOCK and O_NOCTTY
// keep a FIFO or terminal in final position from blocking or attaching.
const (
	dirFlags  = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC | syscall.O_NOCTTY
	fileFlags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY | syscall.O_CLOEXEC
)

type fileID struct{ dev, ino uint64 }

// walkTrace records, in order, the identity of every directory and file a
// walk opened and every symlink target it read. Two walks of the same path
// must produce equal traces.
type walkTrace struct {
	ids   []fileID
	links []string
	paths []string
	modes []uint32
	uids  []uint32
}

// extend returns a copy of t with one more opened component.
func (t walkTrace) extend(id fileID, lexical string, mode, uid uint32) walkTrace {
	return walkTrace{
		ids:   append(append([]fileID{}, t.ids...), id),
		links: append([]string{}, t.links...),
		paths: append(append([]string{}, t.paths...), lexical),
		modes: append(append([]uint32{}, t.modes...), mode),
		uids:  append(append([]uint32{}, t.uids...), uid),
	}
}

// chain lists the opened components with the stats their descriptors
// returned.
func (t walkTrace) chain() []ChainStat {
	out := make([]ChainStat, len(t.paths))
	for i := range t.paths {
		out[i] = ChainStat{Path: t.paths[i], Mode: t.modes[i], Uid: t.uids[i]}
	}
	return out
}

func (t walkTrace) equal(o walkTrace) bool {
	if len(t.ids) != len(o.ids) || len(t.links) != len(o.links) {
		return false
	}
	for i := range t.ids {
		if t.ids[i] != o.ids[i] {
			return false
		}
	}
	for i := range t.links {
		if t.links[i] != o.links[i] {
			return false
		}
	}
	return true
}

type walkPhase int

const (
	phaseFirst walkPhase = iota + 1
	phaseRewalk
)

type stepKind int

const (
	stepOpened stepKind = iota + 1
	stepLinkRead
	stepFinalOpened
)

// walkStep is passed to the test hook after each walk step.
type walkStep struct {
	phase   walkPhase
	kind    stepKind
	lexical string
	target  string
}

// dirLister is the batch listing interface; tests record the batch sizes.
type dirLister interface {
	ReadDir(n int) ([]fs.DirEntry, error)
}

type walker struct {
	hook       func(walkStep)
	newLister  func(*os.File) dirLister
	wrapReader func(io.Reader) io.Reader
	// globDirs and globEntries override the per-glob work budget in tests.
	globDirs, globEntries int
}

var defaultWalker = &walker{}

func (w *walker) step(phase walkPhase, kind stepKind, lexical, target string) {
	if w.hook != nil {
		w.hook(walkStep{phase: phase, kind: kind, lexical: lexical, target: target})
	}
}

func (w *walker) lister(f *os.File) dirLister {
	if w.newLister != nil {
		return w.newLister(f)
	}
	return f
}

type walkResult struct {
	fd      int
	st      syscall.Stat_t
	lexical string
	trace   walkTrace
}

func errnoOf(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}

func openatRetry(dirfd int, name string, flags int) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, flags, 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// readlinkat is the only unsafe code in the module: syscall exports no
// Readlinkat, and golang.org/x/sys is not a permitted dependency. The buffer
// grows from 128 bytes to 4096; a target that fills 4096 bytes is too long.
func readlinkat(dirfd int, name string) (string, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	for size := 128; size <= maxLinkTarget; size *= 2 {
		buf := make([]byte, size)
		var n uintptr
		var errno syscall.Errno
		for {
			n, _, errno = syscall.Syscall6(syscall.SYS_READLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
			if errno != syscall.EINTR {
				break
			}
		}
		if errno != 0 {
			return "", errno
		}
		if int(n) < len(buf) {
			return string(buf[:n]), nil
		}
	}
	return "", errLinkTooLong
}

var errLinkTooLong = errors.New("symlink target longer than 4096 bytes")

func fileIDOf(st *syscall.Stat_t) fileID {
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}
}

func permissionErr(errno syscall.Errno) bool {
	return errno == syscall.EACCES || errno == syscall.EPERM
}

// openErrReason classifies an openat failure that is not a symlink case.
func openErrReason(errno syscall.Errno) Reason {
	switch {
	case permissionErr(errno):
		return ReasonRootRequired
	case errno == syscall.ENOENT:
		return ReasonNotFound
	case errno == syscall.ENXIO || errno == syscall.ENODEV || errno == syscall.EOPNOTSUPP:
		return ReasonNotRegularFile
	}
	return ReasonNone
}

func rootRequiredDetail(component string) string {
	return component + ": " + RootRequiredHint
}

// walk opens requested from "/" on raw descriptors, following symlinks only
// by lexical resolution and re-entry through an approved root. It returns the
// final descriptor, which the caller owns.
func (w *walker) walk(phase walkPhase, requested string, roots []string, wantDir bool) (walkResult, *PathError) {
	current := requested
	hops := 0
	var trace walkTrace
	fail := func(component string, reason Reason, detail string, err error) (walkResult, *PathError) {
		return walkResult{fd: -1}, &PathError{Path: requested, Component: component, Reason: reason, Detail: detail, Err: err}
	}
restart:
	for {
		root, ok := selectRoot(current, roots)
		if !ok {
			return fail(current, ReasonPathOutsideRoots, "", nil)
		}
		rootDepth := len(components(root))
		comps := components(current)
		fd, err := syscall.Open("/", dirFlags, 0)
		if err != nil {
			errno := errnoOf(err)
			if permissionErr(errno) {
				return fail("/", ReasonRootRequired, rootRequiredDetail("/"), err)
			}
			return fail("/", openErrReason(errno), "", err)
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			closeFD(fd)
			return fail("/", ReasonNone, "", err)
		}
		trace.ids = append(trace.ids, fileIDOf(&st))
		trace.paths = append(trace.paths, "/")
		trace.modes = append(trace.modes, st.Mode)
		trace.uids = append(trace.uids, st.Uid)
		w.step(phase, stepOpened, "/", "")
		if len(comps) == 0 {
			if wantDir {
				return walkResult{fd: fd, st: st, lexical: "/", trace: trace}, nil
			}
			closeFD(fd)
			return fail("/", ReasonNotRegularFile, "", nil)
		}
		for i, c := range comps {
			last := i == len(comps)-1
			flags := dirFlags
			if last && !wantDir {
				flags = fileFlags
			}
			lexical := joinComponents(comps[:i+1])
			nfd, err := openatRetry(fd, c, flags)
			if err != nil {
				errno := errnoOf(err)
				if errno == syscall.ELOOP || errno == syscall.ENOTDIR || errno == syscall.EMLINK {
					target, lerr := readlinkat(fd, c)
					if lerr == nil {
						closeFD(fd)
						trace.links = append(trace.links, target)
						w.step(phase, stepLinkRead, lexical, target)
						hops++
						if hops > maxLinkHops {
							return fail(lexical, ReasonSymlinkEscape, "too many links", nil)
						}
						resolved := path.Clean(target)
						if !strings.HasPrefix(target, "/") {
							resolved = path.Join(joinComponents(comps[:i]), target)
						}
						next := path.Join(append([]string{resolved}, comps[i+1:]...)...)
						if _, ok := selectRoot(next, roots); !ok {
							if i < rootDepth {
								rootTarget := path.Join(append([]string{resolved}, comps[i+1:rootDepth]...)...)
								if i == rootDepth-1 {
									return fail(lexical, ReasonSymlinkEscape, fmt.Sprintf("root %s is a symlink; pass --allow-root %s", lexical, rootTarget), nil)
								}
								return fail(lexical, ReasonSymlinkEscape, fmt.Sprintf("root %s is under symlink %s; pass --allow-root %s", root, lexical, rootTarget), nil)
							}
							return fail(lexical, ReasonSymlinkEscape, "link target outside approved roots: "+path.Dir(resolved), nil)
						}
						current = next
						continue restart
					}
					closeFD(fd)
					switch lerrno := errnoOf(lerr); {
					case lerrno == syscall.EINVAL:
						return fail(lexical, ReasonNotRegularFile, "", nil)
					case errors.Is(lerr, errLinkTooLong):
						return fail(lexical, ReasonSymlinkEscape, "link target too long", nil)
					case permissionErr(lerrno):
						return fail(lexical, ReasonRootRequired, rootRequiredDetail(lexical), lerr)
					case lerrno == syscall.ENOENT:
						return fail(lexical, ReasonNotFound, "", lerr)
					default:
						return fail(lexical, ReasonNone, "", lerr)
					}
				}
				closeFD(fd)
				reason := openErrReason(errno)
				detail := ""
				if reason == ReasonRootRequired {
					detail = rootRequiredDetail(lexical)
				}
				return fail(lexical, reason, detail, err)
			}
			var nst syscall.Stat_t
			if err := syscall.Fstat(nfd, &nst); err != nil {
				closeFD(nfd)
				closeFD(fd)
				return fail(lexical, ReasonNone, "", err)
			}
			closeFD(fd)
			fd = nfd
			trace.ids = append(trace.ids, fileIDOf(&nst))
			trace.paths = append(trace.paths, lexical)
			trace.modes = append(trace.modes, nst.Mode)
			trace.uids = append(trace.uids, nst.Uid)
			kind := nst.Mode & syscall.S_IFMT
			wantKind := uint32(syscall.S_IFDIR)
			if last && !wantDir {
				wantKind = syscall.S_IFREG
			}
			if kind != wantKind {
				closeFD(fd)
				return fail(lexical, ReasonNotRegularFile, "", nil)
			}
			w.step(phase, stepOpened, lexical, "")
			if last {
				return walkResult{fd: fd, st: nst, lexical: current, trace: trace}, nil
			}
		}
	}
}

// open runs the first walk, then the post-open re-walk with the same
// resolution rules, and returns the first walk's descriptor only when both
// traces are identical. Nothing is read before the comparison.
func (w *walker) open(p string, roots []string, wantDir bool) (walkResult, *PathError, error) {
	clean, err := checkInputPath(p)
	if err != nil {
		return walkResult{fd: -1}, nil, err
	}
	roots = normalizeRoots(roots)
	first, perr := w.walk(phaseFirst, clean, roots, wantDir)
	if perr != nil {
		return first, perr, nil
	}
	w.step(phaseFirst, stepFinalOpened, first.lexical, "")
	second, perr := w.walk(phaseRewalk, clean, roots, wantDir)
	closeFD(second.fd)
	if perr != nil || !first.trace.equal(second.trace) {
		closeFD(first.fd)
		component := clean
		if perr != nil {
			component = perr.Component
		}
		return walkResult{fd: -1}, &PathError{Path: clean, Component: component, Reason: ReasonChangedDuringWalk, Detail: "changed during walk: " + component}, nil
	}
	return first, nil, nil
}

func (w *walker) openFile(p string, roots []string) (*os.File, string, Reason, error) {
	res, perr, err := w.open(p, roots, false)
	if err != nil {
		return nil, "", ReasonNone, err
	}
	if perr != nil {
		return nil, "", perr.Reason, perr
	}
	// resolved is the verified walk's own lexical result after symlink
	// resolution, so it always describes the file that was opened.
	return os.NewFile(uintptr(res.fd), path.Clean(p)), res.lexical, ReasonNone, nil
}

func (w *walker) openDir(p string, roots []string) (*os.File, DirStat, walkTrace, Reason, error) {
	res, perr, err := w.open(p, roots, true)
	if err != nil {
		return nil, DirStat{}, walkTrace{}, ReasonNone, err
	}
	if perr != nil {
		return nil, DirStat{}, walkTrace{}, perr.Reason, perr
	}
	st := DirStat{Dev: uint64(res.st.Dev), Ino: uint64(res.st.Ino), Mode: res.st.Mode, Uid: res.st.Uid, Gid: res.st.Gid}
	return os.NewFile(uintptr(res.fd), path.Clean(p)), st, res.trace, ReasonNone, nil
}

func (w *walker) readFile(p string, roots []string, max int64) ([]byte, string, Reason, error) {
	f, resolved, reason, err := w.openFile(p, roots)
	if err != nil {
		return nil, "", reason, err
	}
	defer f.Close()
	var r io.Reader = f
	if w.wrapReader != nil {
		r = w.wrapReader(r)
	}
	data, err := ReadBounded(r, max)
	if err != nil {
		return nil, resolved, ReasonNone, err
	}
	return data, resolved, ReasonNone, nil
}

// OpenUnderRoots opens the regular file p through the handle-bound walk of
// plan section 1.4a. reason is ReasonNone on success.
func OpenUnderRoots(p string, roots []string) (f *os.File, resolved string, reason Reason, err error) {
	return defaultWalker.openFile(p, roots)
}

// OpenDirUnderRoots opens the directory p through the same walk and returns
// the descriptor with its fstat result.
func OpenDirUnderRoots(p string, roots []string) (d *os.File, st DirStat, reason Reason, err error) {
	d, st, _, reason, err = defaultWalker.openDir(p, roots)
	return d, st, reason, err
}

// OpenDirChainUnderRoots is OpenDirUnderRoots that also returns the stat of
// every component the verified walk opened, in order: "/", each ancestor,
// the components of any symlink target it re-entered, and the directory
// itself last. The stats come from the walk's own descriptors, so a caller's
// ownership check binds to what was opened, not to a later lookup by name.
func OpenDirChainUnderRoots(p string, roots []string) (*os.File, []ChainStat, Reason, error) {
	d, _, trace, reason, err := defaultWalker.openDir(p, roots)
	if err != nil {
		return nil, nil, reason, err
	}
	return d, trace.chain(), ReasonNone, nil
}

// OpenFileChainUnderRoots is OpenUnderRoots that also returns the component
// stats of the verified walk, the regular file last.
func OpenFileChainUnderRoots(p string, roots []string) (*os.File, []ChainStat, Reason, error) {
	res, perr, err := defaultWalker.open(p, roots, false)
	if err != nil {
		return nil, nil, ReasonNone, err
	}
	if perr != nil {
		return nil, nil, perr.Reason, perr
	}
	return os.NewFile(uintptr(res.fd), path.Clean(p)), res.trace.chain(), ReasonNone, nil
}

// ValidateOperatorRoot accepts an --allow-root directory only when it opens
// as a directory through the walk and neither it nor any ancestor, checked by
// fstat on the held descriptors, is group- or other-writable.
func ValidateOperatorRoot(dir string) (string, error) {
	return defaultWalker.validateOperatorRoot(dir)
}

func (w *walker) validateOperatorRoot(dir string) (string, error) {
	clean, err := checkInputPath(dir)
	if err != nil {
		return "", err
	}
	d, _, trace, _, err := w.openDir(clean, []string{clean})
	if err != nil {
		return "", err
	}
	_ = d.Close()
	for i, mode := range trace.modes {
		if mode&0o022 != 0 {
			return "", &UnsafeRootError{Dir: clean, Component: trace.paths[i]}
		}
	}
	return clean, nil
}

// Glob is the detailed form of GlobUnderRoots.
func Glob(pattern string, roots []string) GlobResult {
	return defaultWalker.globWithBudget(pattern, roots, nil)
}

func GlobWithBudget(pattern string, roots []string, budget GlobWorkBudget) GlobResult {
	return defaultWalker.globWithBudget(pattern, roots, budget)
}

type globState struct {
	w     *walker
	roots []string
	res   GlobResult
	stop  bool
	// dirs and entries count the work of this expansion across all levels.
	dirs, entries       int
	maxDirs, maxEntries int
	budget              GlobWorkBudget
}

func (g *globState) block(err *PathError) {
	if g.res.Err == nil {
		g.res.Err = err
		g.res.Reason = err.Reason
	}
}

func (g *globState) truncate(detail string) {
	if !g.res.Truncated {
		g.res.Truncated = true
		g.res.TruncatedDetail = detail
	}
}

func (w *walker) glob(pattern string, roots []string) GlobResult {
	return w.globWithBudget(pattern, roots, nil)
}

func (w *walker) globWithBudget(pattern string, roots []string, budget GlobWorkBudget) GlobResult {
	comps, err := checkPattern(pattern)
	if err != nil {
		return GlobResult{Err: &PathError{Path: pattern, Component: pattern, Err: err}}
	}
	g := &globState{w: w, roots: normalizeRoots(roots), maxDirs: maxGlobDirs, maxEntries: maxGlobEntries, budget: budget}
	if w.globDirs > 0 {
		g.maxDirs = w.globDirs
	}
	if w.globEntries > 0 {
		g.maxEntries = w.globEntries
	}
	first := len(comps) - 1
	for i, c := range comps {
		if hasMeta(c) {
			first = i
			break
		}
	}
	if len(comps) == 0 {
		return g.res
	}
	prefix := joinComponents(comps[:first])
	if budget != nil && !budget.ReserveGlobDirectory() {
		g.truncate("aggregate glob directory budget exceeded")
		g.res.Directories, g.res.Entries = g.dirs, g.entries
		return g.res
	}
	d, _, prefixTrace, reason, err := w.openDir(prefix, g.roots)
	if err != nil {
		var perr *PathError
		if errors.As(err, &perr) && reason != ReasonNotFound {
			g.block(perr)
		} else if !errors.As(err, &perr) {
			g.res.Err = &PathError{Path: pattern, Component: prefix, Err: err}
		}
		return g.res
	}
	g.expand(d, prefix, prefixTrace, comps[first:])
	_ = d.Close()
	if budget != nil {
		g.dirs++
	}
	g.res.Directories = g.dirs
	g.res.Entries = g.entries
	return g.res
}

// list reads the directory in batches of dirBatch and stops once more than
// maxDirEntries entries have been seen.
func (g *globState) list(d *os.File, dirLex string) ([]fs.DirEntry, bool) {
	l := g.w.lister(d)
	var names []fs.DirEntry
	seen := 0
	for {
		batchSize := dirBatch
		if g.budget != nil {
			remaining := g.budget.RemainingGlobEntries()
			if remaining <= 0 {
				g.truncate("aggregate glob entry budget exceeded")
				g.stop = true
				sortEntries(names)
				return names, true
			}
			if batchSize > remaining {
				batchSize = remaining
			}
		}
		batch, err := l.ReadDir(batchSize)
		if g.budget != nil && len(batch) > 0 && !g.budget.ReserveGlobEntries(len(batch)) {
			g.truncate("aggregate glob entry budget exceeded")
			g.stop = true
			sortEntries(names)
			return names, true
		}
		for _, entry := range batch {
			g.entries++
			if g.entries > g.maxEntries {
				g.truncate(fmt.Sprintf("glob work budget: more than %d entries listed", g.maxEntries))
				g.stop = true
				sortEntries(names)
				return names, true
			}
			seen++
			if seen > maxDirEntries {
				g.truncate(fmt.Sprintf("more than %d entries in %s", maxDirEntries, dirLex))
				sortEntries(names)
				return names, true
			}
			names = append(names, entry)
		}
		if err != nil {
			if err != io.EOF {
				errno := errnoOf(err)
				if permissionErr(errno) {
					g.block(&PathError{Path: dirLex, Component: dirLex, Reason: ReasonRootRequired, Detail: rootRequiredDetail(dirLex), Err: err})
				} else {
					g.block(&PathError{Path: dirLex, Component: dirLex, Err: err})
				}
				return nil, false
			}
			break
		}
		if len(batch) == 0 {
			break
		}
	}
	sortEntries(names)
	return names, true
}

func sortEntries(entries []fs.DirEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
}

func (g *globState) addMatch(p string) {
	if len(g.res.Matches)+len(g.res.DirectoryMatches) >= maxGlobMatches {
		g.truncate(fmt.Sprintf("more than %d matches", maxGlobMatches))
		g.stop = true
		return
	}
	g.res.Matches = append(g.res.Matches, p)
}

func (g *globState) addDirectoryMatch(p string) {
	if len(g.res.Matches)+len(g.res.DirectoryMatches) >= maxGlobMatches {
		g.truncate(fmt.Sprintf("more than %d matches", maxGlobMatches))
		g.stop = true
		return
	}
	g.res.DirectoryMatches = append(g.res.DirectoryMatches, p)
}

// child opens name below the held directory d and verifies it exactly like
// the walk does after its final open: the lexical path is walked again from
// "/" and the (st_dev, st_ino) and link-target sequences must equal the
// parent's sequence plus this directory. A symlink is resolved by a full walk
// from "/" (which carries its own re-walk) so that the approved roots and the
// hop limit apply. Nothing below a directory is listed before it passes.
func (g *globState) child(d *os.File, dirLex, name string, parent walkTrace) (*os.File, walkTrace) {
	g.dirs++
	if g.dirs > g.maxDirs {
		g.truncate(fmt.Sprintf("glob work budget: more than %d directories descended", g.maxDirs))
		g.stop = true
		return nil, walkTrace{}
	}
	if g.budget != nil && !g.budget.ReserveGlobDirectory() {
		g.truncate("aggregate glob directory budget exceeded")
		g.stop = true
		return nil, walkTrace{}
	}
	lexical := path.Join(dirLex, name)
	dirfd := int(d.Fd())
	fd, err := openatRetry(dirfd, name, dirFlags)
	if err == nil {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			closeFD(fd)
			return nil, walkTrace{}
		}
		first := parent.extend(fileIDOf(&st), lexical, st.Mode, st.Uid)
		g.w.step(phaseFirst, stepOpened, lexical, "")
		second, perr := g.w.walk(phaseRewalk, lexical, g.roots, true)
		closeFD(second.fd)
		if perr != nil || !first.equal(second.trace) {
			closeFD(fd)
			g.block(&PathError{Path: lexical, Component: lexical, Reason: ReasonChangedDuringWalk, Detail: "changed during walk: " + lexical})
			return nil, walkTrace{}
		}
		return os.NewFile(uintptr(fd), lexical), first
	}
	errno := errnoOf(err)
	switch {
	case errno == syscall.ELOOP || errno == syscall.ENOTDIR || errno == syscall.EMLINK:
		if _, lerr := readlinkat(dirfd, name); lerr != nil {
			return nil, walkTrace{}
		}
		sub, _, trace, reason, werr := g.w.openDir(lexical, g.roots)
		if werr != nil {
			var perr *PathError
			if errors.As(werr, &perr) && reason != ReasonNotFound && reason != ReasonNotRegularFile {
				g.block(perr)
			}
			return nil, walkTrace{}
		}
		return sub, trace
	case permissionErr(errno):
		g.block(&PathError{Path: lexical, Component: lexical, Reason: ReasonRootRequired, Detail: rootRequiredDetail(lexical), Err: err})
	}
	return nil, walkTrace{}
}

func (g *globState) expand(d *os.File, dirLex string, trace walkTrace, rest []string) {
	if g.stop || len(rest) == 0 {
		return
	}
	c := rest[0]
	final := len(rest) == 1
	var candidates []string
	if hasMeta(c) || final {
		names, ok := g.list(d, dirLex)
		if !ok {
			return
		}
		for _, entry := range names {
			name := entry.Name()
			matched := !hasMeta(c) && name == c
			if hasMeta(c) {
				matched, _ = path.Match(c, name)
			}
			if !matched {
				continue
			}
			if final && entry.IsDir() {
				g.addDirectoryMatch(path.Join(dirLex, name))
				continue
			}
			candidates = append(candidates, name)
		}
	} else {
		candidates = []string{c}
	}
	for _, name := range candidates {
		if g.stop {
			return
		}
		if final {
			g.addMatch(path.Join(dirLex, name))
			continue
		}
		sub, subTrace := g.child(d, dirLex, name, trace)
		if sub == nil {
			continue
		}
		g.expand(sub, path.Join(dirLex, name), subTrace, rest[1:])
		_ = sub.Close()
	}
}
