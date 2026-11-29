// Package procs lists the programs that run on the host outside containers:
// per program its systemd unit, whether it listens on the network, the OS
// packages whose files it has loaded (/proc/<pid>/maps) and the loaded files
// that an update replaced while it ran ("(deleted)" in maps). It also lists
// the setuid-root programs of the system directories. The service ranks the
// findings of code that runs, and of code that answers on the network, first.
//
// The loaded files come from maps.txt, which run.sh writes on the host as
// root ("<pid><TAB><path>" for the processes with the root directory of PID 1,
// so not those of containers). Without it (a run without the wrapper) the
// collector reads /proc/<pid>/maps itself, which needs root on the host. Only
// paths are read, never file contents, memory or arguments.
package procs

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
)

// Limits of the runtime part of the report.
const (
	maxPIDs     = 20000
	maxGroups   = 500
	maxPackages = 1000 // per program
	maxFiles    = 50   // per program
	maxStale    = 100  // per program
	maxPorts    = 20   // per program
	maxSetuid   = 200
	maxWalk     = 200000 // directory entries looked at for setuid programs
)

// Input gives the files the wrapper made (checks.Env.Input).
type Input func(name string) (string, bool)

// mapping is one file a process has loaded.
type mapping struct {
	path    string
	deleted bool
}

// proc is what the collector knows of one process.
type proc struct {
	pid  int
	maps []mapping // in the order of maps: the program first
}

// Read returns the runtime part of the report. packageManager is
// report.Host.PackageManager (apt, apk, dnf, yum, zypper). An error means
// the loaded files could not be read; the report then has no runtime part.
func Read(f hostfs.FS, in Input, packageManager string, socks []listen.Socket) (*report.Runtime, error) {
	rt := &report.Runtime{Processes: []report.Process{}, Setuid: []report.Setuid{}}
	var procs []proc
	if txt, ok := in("maps.txt"); ok {
		hostfs.Say("loaded files of the running programs from maps.txt of the wrapper")
		procs = parseMapsTxt(txt)
		rt.Source = "wrapper"
	} else {
		var err error
		procs, err = readProc(f)
		if err != nil {
			return nil, err
		}
		rt.Source = "proc"
	}
	if len(procs) == 0 {
		return nil, errors.New("no process with loaded files was found")
	}

	setuid := walkSetuid(f)
	want := map[string]bool{}
	for _, p := range procs {
		for _, m := range p.maps {
			want[m.path] = true
		}
	}
	for _, s := range setuid {
		want[s] = true
	}
	owner := owners(f, in, packageManager, want)

	listens := listenOf(socks)
	type group struct {
		report.Process
		pkgs  map[string]bool
		files map[string]bool
		stale map[string]bool
		ports map[int]bool
	}
	groups := map[string]*group{}
	var order []string
	for _, p := range procs {
		if len(p.maps) == 0 {
			continue
		}
		exe := p.maps[0].path
		unit := unitOf(readSmall(f, p.pid, "cgroup"))
		key := unit + "\x00" + exe
		g := groups[key]
		if g == nil {
			if len(groups) >= maxGroups {
				continue
			}
			g = &group{pkgs: map[string]bool{}, files: map[string]bool{}, stale: map[string]bool{}, ports: map[int]bool{}}
			g.Name = report.Clip(report.Printable(strings.TrimSpace(readSmall(f, p.pid, "comm"))), 100)
			if g.Name == "" {
				g.Name = path.Base(exe)
			}
			g.Unit = report.Clip(report.Printable(unit), 200)
			g.Exe = report.Clip(report.Printable(exe), 500)
			groups[key] = g
			order = append(order, key)
		}
		g.Count++
		if l, ok := listens[p.pid]; ok {
			if l.public {
				g.Listen = "public"
			} else if g.Listen == "" {
				g.Listen = "local"
			}
			for port := range l.ports {
				g.ports[port] = true
			}
		}
		for i, m := range p.maps {
			isExe := i == 0
			if !Code(m.path, isExe) {
				continue
			}
			pkg := owner[m.path]
			if pkg != "" {
				g.pkgs[pkg] = true
			}
			if (pkg == "" || isExe) && len(g.files) < maxFiles {
				g.files[report.Clip(report.Printable(m.path), 500)] = true
			}
			if m.deleted && len(g.stale) < maxStale {
				g.stale[m.path+"\x00"+pkg] = true
			}
		}
	}

	for _, k := range order {
		g := groups[k]
		g.Packages = sortedKeys(g.pkgs, maxPackages)
		g.Files = sortedKeys(g.files, maxFiles)
		for _, s := range sortedKeys(g.stale, maxStale) {
			p, pkg, _ := strings.Cut(s, "\x00")
			g.Stale = append(g.Stale, report.Stale{Path: report.Clip(report.Printable(p), 500), Package: pkg})
		}
		for port := range g.ports {
			g.Ports = append(g.Ports, port)
		}
		sort.Ints(g.Ports)
		if len(g.Ports) > maxPorts {
			g.Ports = g.Ports[:maxPorts]
		}
		rt.Processes = append(rt.Processes, g.Process)
	}
	sort.SliceStable(rt.Processes, func(i, j int) bool {
		a, b := rt.Processes[i], rt.Processes[j]
		if listenOrder(a.Listen) != listenOrder(b.Listen) {
			return listenOrder(a.Listen) < listenOrder(b.Listen)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Unit < b.Unit
	})
	for _, s := range setuid {
		if len(rt.Setuid) == maxSetuid {
			break
		}
		rt.Setuid = append(rt.Setuid, report.Setuid{Path: report.Clip(report.Printable(s), 500), Package: owner[s]})
	}
	hostfs.Say("%d programs run (%d processes), %d setuid-root programs", len(rt.Processes), len(procs), len(rt.Setuid))
	return rt, nil
}

func listenOrder(l string) int {
	switch l {
	case "public":
		return 0
	case "local":
		return 1
	}
	return 2
}

func sortedKeys(m map[string]bool, max int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// parseMapsTxt reads maps.txt of the wrapper: "<pid><TAB><path>" with the
// suffix " (deleted)" for a file that is gone, the files of each process in
// the order of its maps.
func parseMapsTxt(txt string) []proc {
	var out []proc
	idx := map[int]int{}
	sc := bufio.NewScanner(strings.NewReader(txt))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		p, file, ok := strings.Cut(sc.Text(), "\t")
		pid, err := strconv.Atoi(p)
		if !ok || err != nil || pid <= 0 || !strings.HasPrefix(file, "/") {
			continue
		}
		i, seen := idx[pid]
		if !seen {
			if len(out) == maxPIDs {
				continue
			}
			i = len(out)
			idx[pid] = i
			out = append(out, proc{pid: pid})
		}
		out[i].maps = addMapping(out[i].maps, file)
	}
	return out
}

// addMapping adds a maps path once, with the " (deleted)" suffix taken off.
func addMapping(ms []mapping, file string) []mapping {
	m := mapping{path: file}
	if p, ok := strings.CutSuffix(file, " (deleted)"); ok {
		m = mapping{path: p, deleted: true}
	}
	for _, x := range ms {
		if x == m {
			return ms
		}
	}
	return append(ms, m)
}

// readProc reads /proc/<pid>/maps of the processes that share the root
// directory of PID 1 (the host, not a container). It needs the rights of
// root on the host: in the container of Docker mode the kernel refuses
// maps of other processes, and run.sh writes maps.txt instead.
func readProc(f hostfs.FS) ([]proc, error) {
	base := filepath.Join(f.Root, "proc")
	root1, err := os.Stat(filepath.Join(base, "1", "root"))
	if err != nil {
		return nil, errors.New("the root directory of PID 1 could not be read (the loaded files of running programs need root on the host)")
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	self := os.Getpid()
	var out []proc
	denied := 0
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		if len(out) == maxPIDs {
			break
		}
		r, err := os.Stat(filepath.Join(base, e.Name(), "root"))
		if err != nil {
			denied++
			continue
		}
		if !os.SameFile(r, root1) {
			continue // a container or a chroot
		}
		b, err := os.ReadFile(filepath.Join(base, e.Name(), "maps"))
		if err != nil {
			denied++
			continue
		}
		p := proc{pid: pid}
		for _, line := range strings.Split(string(b), "\n") {
			if file := mapsPath(line); file != "" {
				p.maps = addMapping(p.maps, file)
			}
		}
		out = append(out, p)
	}
	hostfs.Say("read the loaded files of %d processes (/proc/*/maps, paths only)", len(out))
	if len(out) == 0 && denied > 0 {
		return nil, errors.New("the loaded files of running programs could not be read (/proc/<pid>/maps needs root on the host)")
	}
	return out, nil
}

// mapsPath returns the path of a /proc/<pid>/maps line ("" for anonymous
// memory, [heap], [stack] and the like). The path is the sixth field and
// may contain spaces.
func mapsPath(line string) string {
	rest := line
	for i := 0; i < 5; i++ {
		rest = strings.TrimLeft(rest, " ")
		j := strings.IndexByte(rest, ' ')
		if j < 0 {
			return ""
		}
		rest = rest[j:]
	}
	rest = strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(rest, "/") {
		return ""
	}
	return rest
}

// readSmall reads /proc/<pid>/<name> (comm, cgroup); these are readable
// from the container of Docker mode too.
func readSmall(f hostfs.FS, pid int, name string) string {
	b, err := os.ReadFile(filepath.Join(f.Root, "proc", strconv.Itoa(pid), name))
	if err != nil {
		return ""
	}
	if len(b) > 4096 {
		b = b[:4096]
	}
	return string(b)
}

// unitOf returns the systemd unit of a process from /proc/<pid>/cgroup:
// nginx.service, session-3.scope (a login), user@1000.service (everything
// the user manager runs), init.scope (PID 1). Empty without systemd.
func unitOf(cgroup string) string {
	// cgroup v2 has one line "0::<path>"; on a hybrid system the systemd
	// hierarchy (name=systemd) holds the units and the v2 line may say "/"
	var v2, sd string
	for _, line := range strings.Split(cgroup, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		switch {
		case parts[0] == "0" && parts[1] == "":
			v2 = parts[2]
		case parts[1] == "name=systemd":
			sd = parts[2]
		}
	}
	p := v2
	if sd != "" {
		p = sd
	}
	unit := ""
	for _, s := range strings.Split(p, "/") {
		switch {
		case s == "init.scope":
			return s
		case strings.HasPrefix(s, "user@") && strings.HasSuffix(s, ".service"):
			return s
		case strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".scope"):
			unit = s
		}
	}
	return unit
}

// Code tells whether a loaded file is program code in a system or app
// directory: the program itself (exe), shared libraries, Java archives and
// Node add-ons. Data files that programs map (locale-archive, caches, fonts,
// journal files) are left out.
func Code(p string, exe bool) bool {
	ok := false
	for _, pre := range []string{"/usr/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/bin/", "/sbin/", "/opt/", "/srv/", "/home/"} {
		if strings.HasPrefix(p, pre) {
			ok = true
			break
		}
	}
	if !ok || strings.HasPrefix(p, "/usr/share/") || strings.HasPrefix(p, "/usr/lib/locale/") {
		return false
	}
	if exe {
		return true
	}
	base := path.Base(p)
	return strings.HasSuffix(base, ".so") || strings.Contains(base, ".so.") ||
		strings.HasSuffix(base, ".jar") || strings.HasSuffix(base, ".node")
}

// listenState is what the sockets of one process show.
type listenState struct {
	public bool
	ports  map[int]bool
}

// listenOf maps each pid that holds a listening socket to what it listens
// on. Loopback, private and link-local addresses count as local.
func listenOf(socks []listen.Socket) map[int]*listenState {
	out := map[int]*listenState{}
	for _, s := range socks {
		for _, pid := range s.PIDs {
			l := out[pid]
			if l == nil {
				l = &listenState{ports: map[int]bool{}}
				out[pid] = l
			}
			if listen.Public(s.Addr) {
				l.public = true
			}
			l.ports[s.Port] = true
		}
	}
	return out
}

// usrAlias is the other name of a path on a system with /bin, /sbin and
// /lib* merged into /usr: maps shows /usr/lib/x86_64-linux-gnu/libc.so.6
// where dpkg lists /lib/x86_64-linux-gnu/libc.so.6, and the other way round.
func usrAlias(p string) string {
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"} {
		if strings.HasPrefix(p, "/usr"+d) {
			return strings.TrimPrefix(p, "/usr")
		}
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return ""
}

// owners returns the OS package of each wanted path that one owns: dpkg from
// /var/lib/dpkg/info/*.list, apk from /lib/apk/db/installed, RPM from
// rpm-owners.txt of the wrapper ("<path><TAB><name>").
func owners(f hostfs.FS, in Input, pm string, want map[string]bool) map[string]string {
	out := map[string]string{}
	alias := map[string]string{}
	for p := range want {
		if a := usrAlias(p); a != "" && !want[a] {
			alias[a] = p
		}
	}
	add := func(file, pkg string) {
		if want[file] {
			if out[file] == "" {
				out[file] = pkg
			}
		} else if orig, ok := alias[file]; ok && out[orig] == "" {
			out[orig] = pkg
		}
	}
	switch pm {
	case "apt":
		ents, err := f.ReadDir("/var/lib/dpkg/info")
		if err != nil {
			return out
		}
		n := 0
		for _, e := range ents {
			name, ok := strings.CutSuffix(e.Name(), ".list")
			if !ok {
				continue
			}
			pkg, _, _ := strings.Cut(name, ":") // libssl3:amd64
			real, err := f.Host("/var/lib/dpkg/info/" + e.Name())
			if err != nil {
				continue
			}
			fh, err := os.Open(real)
			if err != nil {
				continue
			}
			n++
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				add(sc.Text(), pkg)
			}
			fh.Close()
		}
		hostfs.Say("owners of the loaded files from %d file lists in /var/lib/dpkg/info", n)
	case "apk":
		b, err := f.ReadFile("/lib/apk/db/installed")
		if err != nil {
			return out
		}
		var pkg, dir string
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok || len(k) != 1 {
				continue
			}
			switch k {
			case "P":
				pkg, dir = v, ""
			case "F":
				dir = v
			case "R":
				add("/"+path.Join(dir, v), pkg)
			}
		}
	default:
		txt, ok := in("rpm-owners.txt")
		if !ok {
			return out
		}
		hostfs.Say("owners of the loaded files from rpm-owners.txt of the wrapper")
		for _, line := range strings.Split(txt, "\n") {
			file, pkg, ok := strings.Cut(line, "\t")
			if ok && pkg != "" && !strings.ContainsAny(pkg, " \t/") {
				add(file, report.Printable(pkg))
			}
		}
	}
	return out
}

// setuidDirs are the directories looked at for setuid-root programs, with
// how deep: /usr/lib/openssh/ssh-keysign and
// /usr/lib/polkit-1/polkit-agent-helper-1 are two levels down.
var setuidDirs = []struct {
	dir   string
	depth int
}{
	{"/usr/bin", 1}, {"/usr/sbin", 1}, {"/usr/local/bin", 1}, {"/usr/local/sbin", 1},
	{"/usr/libexec", 3}, {"/usr/lib", 2}, {"/usr/lib64", 2}, {"/bin", 1}, {"/sbin", 1},
}

// walkSetuid lists the regular files owned by root with the setuid bit in
// setuidDirs (host paths, sorted). Directories that resolve to one already
// walked (/bin -> /usr/bin) are skipped.
func walkSetuid(f hostfs.FS) []string {
	var dirs []os.FileInfo // walked, compared by device and inode
	visit := func(real string) bool {
		fi, err := os.Stat(real)
		if err != nil || !fi.IsDir() {
			return false
		}
		for _, d := range dirs {
			if os.SameFile(d, fi) {
				return false
			}
		}
		dirs = append(dirs, fi)
		return true
	}
	var out []string
	left := maxWalk
	var walk func(host, real string, depth int)
	walk = func(host, real string, depth int) {
		ents, err := os.ReadDir(real)
		if err != nil {
			return
		}
		for _, e := range ents {
			if left <= 0 {
				return
			}
			left--
			hp, rp := path.Join(host, e.Name()), filepath.Join(real, e.Name())
			if e.IsDir() {
				if depth > 1 && visit(rp) {
					walk(hp, rp, depth-1)
				}
				continue
			}
			if !e.Type().IsRegular() {
				continue
			}
			fi, err := e.Info()
			if err != nil || fi.Mode()&fs.ModeSetuid == 0 {
				continue
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				continue
			}
			out = append(out, hp)
		}
	}
	for _, d := range setuidDirs {
		real, err := f.Host(d.dir)
		if err != nil || !visit(real) {
			continue
		}
		walk(d.dir, real, d.depth)
	}
	sort.Strings(out)
	hostfs.Say("looked for setuid-root programs in the system directories (%d found)", len(out))
	return out
}
