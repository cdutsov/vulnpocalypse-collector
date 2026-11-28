package sbom

// Regression tests for finding A-2 of the security review (phase 3,
// log/review-security.md): the Java archive reader has limits, refuses zip
// bombs and reads the archives of an image one at a time.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// overlappingZip builds a zip whose central directory lists k entries
// (x0000.jar, x0001.jar, ...) that all point to the same deflated data of
// size bytes of zeros: the "overlapping files" zip bomb.
func overlappingZip(t *testing.T, k, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "x0000.jar", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(make([]byte, size))
	zw.Close()
	b := buf.Bytes()
	eocd := len(b) - 22
	if binary.LittleEndian.Uint32(b[eocd:]) != 0x06054b50 {
		t.Fatal("no end of central directory record")
	}
	cdOff := int(binary.LittleEndian.Uint32(b[eocd+16:]))
	cdSize := int(binary.LittleEndian.Uint32(b[eocd+12:]))
	entry := b[cdOff : cdOff+cdSize]
	var cd bytes.Buffer
	for i := 0; i < k; i++ {
		e := append([]byte{}, entry...)
		name := []byte("x0000.jar")
		copy(name[1:5], []byte{byte('0' + i/1000%10), byte('0' + i/100%10), byte('0' + i/10%10), byte('0' + i%10)})
		copy(e[46:46+len(name)], name)
		cd.Write(e)
	}
	out := append([]byte{}, b[:cdOff]...)
	out = append(out, cd.Bytes()...)
	end := append([]byte{}, b[eocd:]...)
	binary.LittleEndian.PutUint16(end[8:], uint16(k))
	binary.LittleEndian.PutUint16(end[10:], uint16(k))
	binary.LittleEndian.PutUint32(end[12:], uint32(cd.Len()))
	binary.LittleEndian.PutUint32(end[16:], uint32(cdOff))
	return append(out, end...)
}

// A jar whose central directory lists 200 entries on the same deflated MB is
// refused before anything is inflated.
func TestZipOverlappingEntriesRefused(t *testing.T) {
	const k, size = 200, 1 << 20
	data := overlappingZip(t, k, size)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s := newJavaScan()
	s.add("bomb.jar", bytes.NewReader(data), int64(len(data)))
	res := s.done()
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	if res.Skipped != 1 || len(res.Limits) != 1 || !strings.Contains(res.Limits[0], "share data") {
		t.Errorf("want the jar skipped as a zip bomb, got %+v", res)
	}
	if alloc > 8<<20 {
		t.Errorf("%d MB allocated for a jar of %d bytes", alloc>>20, len(data))
	}
}

// dockerSaveTar writes a minimal docker save tar with one gzip layer that
// holds n jars of size bytes of zeros each.
func dockerSaveTar(t *testing.T, n, size int) string {
	t.Helper()
	var layer bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&layer, gzip.BestCompression)
	lt := tar.NewWriter(gz)
	zero := make([]byte, size)
	for i := 0; i < n; i++ {
		lt.WriteHeader(&tar.Header{Name: "app/lib/big" + string(rune('a'+i)) + ".jar", Mode: 0o644, Size: int64(size), Typeflag: tar.TypeReg})
		lt.Write(zero)
	}
	lt.Close()
	gz.Close()
	manifest, _ := json.Marshal([]map[string]any{{"Config": "c.json", "RepoTags": []string{"evil:1"}, "Layers": []string{"layer.tar.gz"}}})
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, f := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"layer.tar.gz", layer.Bytes()}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
		tw.Write(f.data)
	}
	tw.Close()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// peakHeap runs f and samples the heap in use while it runs.
func peakHeap(f func()) uint64 {
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	runtime.GC()
	f()
	close(stop)
	<-done
	return peak.Load()
}

// The archives of an image are read one at a time: 16 jars of 16 MB (256 MB)
// from a layer of a few hundred KB do not all sit in memory at once.
func TestJavaImageReadsOneArchiveAtATime(t *testing.T) {
	const n, size = 16, 16 << 20
	p := dockerSaveTar(t, n, size)
	var res JavaResult
	var err error
	peak := peakHeap(func() { res, err = JavaImage(p) })
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("peak heap %d MB, %+v", peak>>20, res.Limits)
	if res.Skipped != n {
		t.Errorf("want %d archives skipped (not zip files), got %+v", n, res)
	}
	if peak > 100<<20 {
		t.Errorf("peak heap %d MB for %d archives of %d MB", peak>>20, n, size>>20)
	}
}

// A place stops reading archives when the read limit is used up, and says so.
func TestJavaReadLimit(t *testing.T) {
	old := maxRead
	maxRead = 40 << 20
	defer func() { maxRead = old }()
	res, err := JavaImage(dockerSaveTar(t, 8, 16<<20))
	if err != nil {
		t.Fatal(err)
	}
	limit := ""
	for _, l := range res.Limits {
		if strings.Contains(l, "read limit") {
			limit = l
		}
	}
	if !strings.HasPrefix(limit, "6: ") {
		t.Errorf("want 6 archives over the read limit, got %+v", res.Limits)
	}
}

// Nested archives over 64 MB are skipped; an archive with more entries than
// the limit is skipped before archive/zip reads its directory.
func TestJavaNestedAndEntryLimits(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "BOOT-INF/lib/huge.jar", Method: zip.Deflate})
	w.Write(make([]byte, 65<<20))
	zw.Close()
	s := newJavaScan()
	s.add("app.jar", bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if res := s.done(); res.Skipped != 1 || !strings.Contains(strings.Join(res.Limits, ";"), "nested archive over 64 MB") {
		t.Errorf("nested: %+v", res)
	}

	data := overlappingZip(t, 1, 10)
	binary.LittleEndian.PutUint16(data[len(data)-22+10:], 0xffff) // claims 65535 entries
	// a zip64 locator and record that claim 10 million
	z64 := make([]byte, 56)
	binary.LittleEndian.PutUint32(z64, 0x06064b50)
	binary.LittleEndian.PutUint64(z64[32:], 10_000_000)
	loc := make([]byte, 20)
	binary.LittleEndian.PutUint32(loc, 0x07064b50)
	binary.LittleEndian.PutUint64(loc[8:], uint64(len(data)-22))
	big := append(append(append(append([]byte{}, data[:len(data)-22]...), z64...), loc...), data[len(data)-22:]...)
	s = newJavaScan()
	s.add("many.jar", bytes.NewReader(big), int64(len(big)))
	if res := s.done(); res.Skipped != 1 || !strings.Contains(strings.Join(res.Limits, ";"), "more than 200000 entries") {
		t.Errorf("entries: %+v", res)
	}
}
