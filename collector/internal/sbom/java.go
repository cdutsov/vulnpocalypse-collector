package sbom

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Trivy needs its Java database (about 1 GB) to read Java archives, so the
// collector skips them in Trivy and reads them itself: every jar, war, ear and par
// file, and the archives nested in it (Spring Boot, WEB-INF/lib), is named by
// its META-INF/maven/*/*/pom.properties. Archives without that file are
// counted, not listed.
//
// Archives come from images that anyone can publish, so the reader has
// limits: archive and entry sizes, central directory size, number of archives
// and bytes read per place, nesting depth. Zips whose entries share data (a
// zip bomb) are refused. An archive over a limit is skipped and counted, with
// the reason in JavaResult.Limits.

// JavaPkg is one Maven package found in a Java archive.
type JavaPkg struct {
	Group, Artifact, Version string
}

// JavaApp is one archive file with the packages found in it.
type JavaApp struct {
	Path string
	Pkgs []JavaPkg
}

// JavaResult is what a Java scan found.
type JavaResult struct {
	Apps    []JavaApp
	Unnamed int      // archives without pom.properties
	Skipped int      // archives over a limit or unreadable
	Limits  []string // why archives were skipped: "2 archives over 256 MB", ...
}

const (
	maxArchive  = 256 << 20 // an archive file (in a layer or a directory)
	maxNested   = 64 << 20  // a compressed archive inside an archive
	maxDirOuter = 32 << 20  // central directory of an archive file
	maxDirInner = 16 << 20  // central directory of a nested archive
	maxEntries  = 200_000   // entries of one archive
	maxArchives = 5_000     // archives opened per place, nested ones included
	maxDepth    = 3         // nesting below the archive file
	maxIndex    = 20_000    // Java archives of one image
)

// maxRead is the number of bytes read from layers or inflated per place (a
// variable for the tests).
var maxRead int64 = 2 << 30

// javaScan holds the limits of one place.
type javaScan struct {
	res      JavaResult
	archives int
	read     int64
	reasons  map[string]int
}

func newJavaScan() *javaScan { return &javaScan{reasons: map[string]int{}} }

func (s *javaScan) skip(why string) {
	s.res.Skipped++
	s.reasons[why]++
}

// use counts n bytes against the read limit; false when it is used up.
func (s *javaScan) use(n int64) bool {
	if s.read+n > maxRead {
		s.skip("read limit of 2 GB per place reached")
		return false
	}
	s.read += n
	return true
}

func (s *javaScan) done() JavaResult {
	keys := make([]string, 0, len(s.reasons))
	for k := range s.reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s.res.Limits = append(s.res.Limits, fmt.Sprintf("%d: %s", s.reasons[k], k))
	}
	return s.res
}

func isJavaArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear", ".par":
		return true
	}
	return false
}

// zipDirectory reads the end of central directory record (and the zip64 one)
// and returns the number of entries and the length of the file from the start
// of the central directory: archive/zip makes one File per header there, so
// both are checked before it reads them.
func zipDirectory(r io.ReaderAt, size int64) (entries uint64, dirLen int64, ok bool) {
	const eocdLen = 22
	n := min(size, eocdLen+65535)
	buf := make([]byte, n)
	if _, err := r.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return 0, 0, false
	}
	for i := len(buf) - eocdLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) != 0x06054b50 {
			continue
		}
		eocd := size - n + int64(i)
		entries = uint64(binary.LittleEndian.Uint16(buf[i+10:]))
		dirSize := int64(binary.LittleEndian.Uint32(buf[i+12:]))
		dirOff := int64(binary.LittleEndian.Uint32(buf[i+16:]))
		if j := i - 20; j >= 0 && binary.LittleEndian.Uint32(buf[j:]) == 0x07064b50 {
			off := int64(binary.LittleEndian.Uint64(buf[j+8:]))
			var z [56]byte
			if off >= 0 && off <= size-56 {
				if _, err := r.ReadAt(z[:], off); err == nil && binary.LittleEndian.Uint32(z[:]) == 0x06064b50 {
					entries = max(entries, binary.LittleEndian.Uint64(z[32:]))
					dirSize = max(dirSize, int64(binary.LittleEndian.Uint64(z[40:])&(1<<62-1)))
					if o := int64(binary.LittleEndian.Uint64(z[48:]) & (1<<62 - 1)); o < dirOff || dirOff == 0xffffffff {
						dirOff = o
					}
				}
			}
		}
		start := min(dirOff, eocd-dirSize)
		if start < 0 {
			start = 0
		}
		return entries, size - start, true
	}
	return 0, 0, false
}

// readArchive lists the packages of one archive, with nested archives.
func (s *javaScan) readArchive(r io.ReaderAt, size int64, depth int) []JavaPkg {
	if s.archives++; s.archives > maxArchives {
		s.skip("more than 5000 archives in one place")
		return nil
	}
	dirMax := int64(maxDirOuter)
	if depth > 0 {
		dirMax = maxDirInner
	}
	entries, dirLen, ok := zipDirectory(r, size)
	switch {
	case !ok:
		s.skip("not a zip file")
		return nil
	case entries > maxEntries:
		s.skip("more than 200000 entries")
		return nil
	case dirLen > dirMax:
		s.skip("central directory over the size limit")
		return nil
	}
	zr, err := zip.NewReader(r, size)
	if err != nil || len(zr.File) > maxEntries {
		s.skip("not a zip file")
		return nil
	}
	// the entries that are read: pom.properties and nested archives
	type part struct {
		f        *zip.File
		off, end int64
		nested   bool
	}
	var parts []part
	for _, f := range zr.File {
		pom := strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties")
		nested := isJavaArchive(f.Name) && depth < maxDepth
		if !pom && !nested {
			continue
		}
		off, err := f.DataOffset()
		if err != nil || f.CompressedSize64 > uint64(size) || off+int64(f.CompressedSize64) > size {
			s.skip("not a zip file")
			return nil
		}
		parts = append(parts, part{f, off, off + int64(f.CompressedSize64), nested})
	}
	// entries whose data overlap: the "overlapping files" zip bomb
	sorted := append([]part{}, parts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].off < sorted[j].off })
	for i := 1; i < len(sorted); i++ {
		if sorted[i].off < sorted[i-1].end {
			s.skip("entries share data (zip bomb)")
			return nil
		}
	}
	var pkgs []JavaPkg
	for _, p := range parts {
		f := p.f
		if !p.nested {
			if pk, ok := s.pomProperties(f); ok {
				pkgs = append(pkgs, pk)
			}
			continue
		}
		var inner io.ReaderAt
		var innerSize int64
		switch {
		case f.Method == zip.Store && f.CompressedSize64 == f.UncompressedSize64:
			// stored (Spring Boot): read in place
			inner, innerSize = io.NewSectionReader(r, p.off, int64(f.CompressedSize64)), int64(f.CompressedSize64)
		case f.UncompressedSize64 > maxNested:
			s.skip("nested archive over 64 MB")
			continue
		default:
			if !s.use(int64(f.UncompressedSize64)) {
				return pkgs
			}
			rc, err := f.Open()
			if err != nil {
				s.skip("unreadable")
				continue
			}
			data, err := io.ReadAll(io.LimitReader(rc, maxNested+1))
			rc.Close()
			if err != nil || len(data) > maxNested {
				s.skip("nested archive over 64 MB or unreadable")
				continue
			}
			inner, innerSize = bytes.NewReader(data), int64(len(data))
		}
		n := s.readArchive(inner, innerSize, depth+1)
		if len(n) == 0 {
			s.res.Unnamed++
		}
		pkgs = append(pkgs, n...)
	}
	return pkgs
}

func (s *javaScan) pomProperties(f *zip.File) (JavaPkg, bool) {
	if !s.use(64 << 10) {
		return JavaPkg{}, false
	}
	rc, err := f.Open()
	if err != nil {
		return JavaPkg{}, false
	}
	defer rc.Close()
	var p JavaPkg
	sc := bufio.NewScanner(io.LimitReader(rc, 64<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			p.Group = strings.TrimSpace(v)
		case "artifactId":
			p.Artifact = strings.TrimSpace(v)
		case "version":
			p.Version = strings.TrimSpace(v)
		}
	}
	return p, p.Group != "" && p.Artifact != "" && p.Version != "" && !strings.Contains(p.Version, "${")
}

func (s *javaScan) add(name string, r io.ReaderAt, size int64) {
	pkgs := s.readArchive(r, size, 0)
	if len(pkgs) == 0 {
		s.res.Unnamed++
		return
	}
	s.res.Apps = append(s.res.Apps, JavaApp{Path: name, Pkgs: dedupe(pkgs)})
}

func dedupe(p []JavaPkg) []JavaPkg {
	sort.Slice(p, func(i, j int) bool {
		return p[i].Group+":"+p[i].Artifact+":"+p[i].Version < p[j].Group+":"+p[j].Artifact+":"+p[j].Version
	})
	out := p[:0]
	for i, x := range p {
		if i == 0 || x != p[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// JavaDir reads the Java archives below dir; paths are reported relative to
// dir. The files are read in place, not loaded.
func JavaDir(dir string) (JavaResult, error) {
	s := newJavaScan()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() || !isJavaArchive(d.Name()) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			s.skip("unreadable")
			return nil
		}
		if fi.Size() > maxArchive {
			s.skip("archive over 256 MB")
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			s.skip("unreadable")
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		s.add(filepath.ToSlash(rel), f, fi.Size())
		f.Close()
		return nil
	})
	return s.done(), err
}

// layerReader opens a layer of a docker save tar: gzip or uncompressed; zstd
// layers are not read (nil).
func layerReader(f *os.File, off, size int64) (io.Reader, error) {
	br := bufio.NewReader(io.NewSectionReader(f, off, size))
	magic, _ := br.Peek(4)
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		return gzip.NewReader(br)
	case bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return nil, nil
	}
	return br, nil
}

// JavaImage reads the Java archives in the layers of a `docker save` tar
// (Docker and OCI layouts, uncompressed or gzip layers). A first pass over the
// layers finds the archives that are still there after the last layer
// (whiteouts and replaced files applied); a second pass reads those, one at a
// time.
func JavaImage(tarPath string) (JavaResult, error) {
	s := newJavaScan()
	f, err := os.Open(tarPath)
	if err != nil {
		return s.done(), err
	}
	defer f.Close()
	// index the outer tar: name -> data offset and size
	type entry struct{ off, size int64 }
	idx := map[string]entry{}
	cr := &countReader{r: f}
	tr := tar.NewReader(cr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return s.done(), fmt.Errorf("read %s: %w", tarPath, err)
		}
		if h.Typeflag == tar.TypeReg && len(idx) < 10_000 {
			idx[path.Clean(h.Name)] = entry{cr.n, h.Size}
		}
	}
	m, ok := idx["manifest.json"]
	if !ok || m.size > 1<<20 {
		return s.done(), fmt.Errorf("%s: no manifest.json (not a docker save tar)", tarPath)
	}
	var manifest []struct{ Layers []string }
	if err := json.NewDecoder(io.NewSectionReader(f, m.off, m.size)).Decode(&manifest); err != nil || len(manifest) == 0 {
		return s.done(), fmt.Errorf("%s: manifest.json: %v", tarPath, err)
	}
	layers := manifest[0].Layers
	if len(layers) > 1000 {
		return s.done(), fmt.Errorf("%s: %d layers", tarPath, len(layers))
	}

	// pass 1: where each archive of the final file system is (layer, entry number)
	type loc struct {
		layer, entry int
		size         int64
	}
	final := map[string]loc{}
	tooMany := false
	for li, l := range layers {
		e, ok := idx[path.Clean(l)]
		if !ok {
			return s.done(), fmt.Errorf("%s: layer %s is missing", tarPath, l)
		}
		r, err := layerReader(f, e.off, e.size)
		if err != nil {
			return s.done(), fmt.Errorf("layer %s: %w", l, err)
		}
		if r == nil {
			s.skip("zstd layer, not read")
			continue
		}
		lt := tar.NewReader(r)
		for n := 0; ; n++ {
			h, err := lt.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return s.done(), fmt.Errorf("layer %s: %w", l, err)
			}
			name := path.Clean("/" + h.Name)
			dir, base := path.Split(name)
			switch {
			case base == ".wh..wh..opq": // opaque directory: drop what lower layers had in it
				for p := range final {
					if strings.HasPrefix(p, dir) {
						delete(final, p)
					}
				}
				continue
			case strings.HasPrefix(base, ".wh."):
				gone := path.Join(dir, strings.TrimPrefix(base, ".wh."))
				for p := range final {
					if p == gone || strings.HasPrefix(p, gone+"/") {
						delete(final, p)
					}
				}
				continue
			}
			delete(final, name)
			if h.Typeflag != tar.TypeReg || !isJavaArchive(name) || osPackaged(name) {
				continue
			}
			if len(final) >= maxIndex {
				tooMany = true
				continue
			}
			final[name] = loc{li, n, h.Size}
		}
	}
	if tooMany {
		s.skip("more than 20000 Java archives in the image")
	}

	// pass 2: read the archives, layer by layer, one at a time
	byLayer := map[int]map[int]string{}
	for name, lc := range final {
		if lc.size > maxArchive {
			s.skip("archive over 256 MB")
			continue
		}
		if byLayer[lc.layer] == nil {
			byLayer[lc.layer] = map[int]string{}
		}
		byLayer[lc.layer][lc.entry] = name
	}
	var apps []JavaApp
	for li, l := range layers {
		want := byLayer[li]
		if len(want) == 0 {
			continue
		}
		e := idx[path.Clean(l)]
		r, err := layerReader(f, e.off, e.size)
		if err != nil || r == nil {
			return s.done(), fmt.Errorf("layer %s: %v", l, err)
		}
		lt := tar.NewReader(r)
		for n := 0; len(want) > 0; n++ {
			h, err := lt.Next()
			if err != nil {
				return s.done(), fmt.Errorf("layer %s: %v", l, err)
			}
			name, ok := want[n]
			if !ok {
				continue
			}
			delete(want, n)
			if !s.use(h.Size) {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(lt, maxArchive))
			if err != nil {
				return s.done(), fmt.Errorf("layer %s: %w", l, err)
			}
			s.add(strings.TrimPrefix(name, "/"), bytes.NewReader(data), int64(len(data)))
		}
		apps = append(apps, s.res.Apps...)
		s.res.Apps = nil
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Path < apps[j].Path })
	s.res.Apps = apps
	return s.done(), nil
}

// osPackaged tells whether an archive sits where Debian and RHEL packages put
// theirs; those come with the OS package list and may carry backported fixes.
func osPackaged(name string) bool {
	return strings.HasPrefix(name, "/usr/share/java/") || strings.HasPrefix(name, "/usr/share/maven-repo/") ||
		strings.HasPrefix(name, "/usr/lib/jvm/")
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// AddJava appends the Java packages to a minimised SBOM: one application
// component per archive (as Trivy writes them) with its Maven packages.
func AddJava(min []byte, res JavaResult) ([]byte, error) {
	if len(res.Apps) == 0 {
		return min, nil
	}
	var b bom
	if err := json.Unmarshal(min, &b); err != nil {
		return nil, err
	}
	n := 0
	next := func() string { n++; return "java-" + strconv.Itoa(n) }
	var rootDeps []string
	for _, app := range res.Apps {
		ref := next()
		rootDeps = append(rootDeps, ref)
		b.Components = append(b.Components, component{BOMRef: ref, Type: "application", Name: path.Base(app.Path), Properties: []property{
			{"aquasecurity:trivy:Class", "lang-pkgs"}, {"aquasecurity:trivy:Type", "jar"}}})
		dep := dependency{Ref: ref}
		for _, p := range app.Pkgs {
			pr := next()
			b.Components = append(b.Components, component{BOMRef: pr, Type: "library", Group: p.Group, Name: p.Artifact, Version: p.Version,
				PURL: fmt.Sprintf("pkg:maven/%s/%s@%s", p.Group, p.Artifact, p.Version),
				Properties: []property{{"aquasecurity:trivy:PkgID", p.Group + ":" + p.Artifact + ":" + p.Version}, {"aquasecurity:trivy:PkgType", "jar"}}})
			dep.DependsOn = append(dep.DependsOn, pr)
		}
		b.Dependencies = append(b.Dependencies, dep)
	}
	if b.Metadata != nil && b.Metadata.Component != nil && b.Metadata.Component.BOMRef != "" {
		root := b.Metadata.Component.BOMRef
		found := false
		for i := range b.Dependencies {
			if b.Dependencies[i].Ref == root {
				b.Dependencies[i].DependsOn = append(b.Dependencies[i].DependsOn, rootDeps...)
				found = true
			}
		}
		if !found {
			b.Dependencies = append(b.Dependencies, dependency{Ref: root, DependsOn: rootDeps})
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
