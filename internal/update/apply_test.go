package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type entry struct {
	name, body string
	typ        byte
}

func tgz(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, e := range es {
		if e.typ == 0 {
			e.typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Linkname: "/etc/passwd"}
		if e.typ == tar.TypeReg {
			h.Linkname, h.Size = "", int64(len(e.body))
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			_, _ = w.Write([]byte(e.body))
		}
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

const pkg = "certsmith-1.1.0-linux-amd64"

// world is a release host, an installation, and a record of the commands the updater ran.
type world struct {
	a     *Applier
	files map[string][]byte
	ran   []string
	fail  string // the command that fails
	priv  ed25519.PrivateKey
}

func newWorld(t *testing.T) *world {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w := &world{files: map[string][]byte{}, priv: priv}
	w.release(tgz(t, entry{name: pkg + "/", typ: tar.TypeDir}, entry{name: pkg + "/install.sh", body: "echo"}, entry{name: pkg + "/certsmith-linux-amd64", body: "new"}))
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, ok := w.files[strings.TrimPrefix(r.URL.Path, "/o/r/releases/download/v1.1.0/")]
		if !ok {
			http.NotFound(rw, r)
			return
		}
		_, _ = rw.Write(b)
	}))
	t.Cleanup(srv.Close)
	d := t.TempDir()
	data := filepath.Join(d, "data")
	_ = os.MkdirAll(data, 0o700)
	_ = os.WriteFile(filepath.Join(data, "db.json"), []byte("the data"), 0o600)
	w.a = &Applier{DataDir: data, Status: filepath.Join(d, "status.json"), Backups: filepath.Join(d, "backups"), Repo: "o/r", Base: srv.URL,
		Arch: "amd64", Current: "1.0.0", Key: pub, Client: srv.Client(),
		Run: func(_ context.Context, dir, name string, args ...string) ([]byte, error) {
			c := strings.Join(append([]string{name}, args...), " ")
			w.ran = append(w.ran, c)
			if name == "sh" {
				if b, _ := os.ReadFile(filepath.Join(dir, "certsmith-linux-amd64")); string(b) != "new" {
					t.Errorf("the installer was run without the release")
				}
			}
			if c == w.fail {
				return []byte("it broke"), errors.New("exit 1")
			}
			return nil, nil
		}}
	return w
}

func (w *world) release(archive []byte) {
	sum := sha256.Sum256(archive)
	w.files[pkg+".tar.gz"] = archive
	w.files["SHA256SUMS"] = []byte(hex.EncodeToString(sum[:]) + "  ./" + pkg + ".tar.gz\n")
	w.files["SHA256SUMS.sig"] = Sign(w.priv, w.files["SHA256SUMS"])
}

func (w *world) apply(t *testing.T, version string) (error, *Status) {
	t.Helper()
	if err := WriteRequest(w.a.DataDir, version); err != nil {
		t.Fatal(err)
	}
	err := w.a.Apply(context.Background())
	if _, serr := os.Lstat(filepath.Join(w.a.DataDir, RequestName)); serr == nil {
		t.Error("the request is still there: it would be carried out again and again")
	}
	return err, ReadStatus(w.a.Status)
}

func TestAnUpdateIsFetchedVerifiedBackedUpAndInstalled(t *testing.T) {
	w := newWorld(t)
	err, st := w.apply(t, "v1.1.0")
	if err != nil || st == nil || st.State != "done" || st.Version != "v1.1.0" {
		t.Fatalf("%v %+v", err, st)
	}
	if got := strings.Join(w.ran, "; "); got != "systemctl stop certsmith.service; sh ./install.sh" {
		t.Fatalf("ran %s", got)
	}
	bs, _ := filepath.Glob(w.a.Backups + "/before-1.1.0-*.tar.gz")
	if len(bs) != 1 {
		t.Fatal("no backup")
	}
	if s, _ := os.Stat(bs[0]); s.Mode().Perm() != 0o600 {
		t.Errorf("the backup holds keys and is %v", s.Mode())
	}
	f, _ := os.Open(bs[0])
	z, _ := gzip.NewReader(f)
	found := false
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err != nil {
			break
		}
		if h.Name == "db.json" {
			var b bytes.Buffer
			_, _ = b.ReadFrom(r)
			found = b.String() == "the data"
		}
	}
	if !found {
		t.Error("the data is not in the backup")
	}
}

func TestAnythingWrongWithAReleaseChangesNothing(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	good := entry{name: pkg + "/install.sh", body: "x"}
	for name, spoil := range map[string]func(*world){
		"not signed":            func(w *world) { delete(w.files, "SHA256SUMS.sig") },
		"signed by another key": func(w *world) { w.files["SHA256SUMS.sig"] = Sign(other, w.files["SHA256SUMS"]) },
		"a signature of no use": func(w *world) { w.files["SHA256SUMS.sig"] = []byte("AAAA") },
		"sums changed":          func(w *world) { w.files["SHA256SUMS"] = append(w.files["SHA256SUMS"], '\n') },
		"archive changed":       func(w *world) { w.files[pkg+".tar.gz"] = append(w.files[pkg+".tar.gz"], 0) },
		"another version's sums": func(w *world) {
			w.files["SHA256SUMS"] = bytes.ReplaceAll(w.files["SHA256SUMS"], []byte("1.1.0"), []byte("1.0.9"))
			w.files["SHA256SUMS.sig"] = Sign(w.priv, w.files["SHA256SUMS"])
		},
		"leads out of its directory": func(w *world) { w.release(tgz(t, good, entry{name: pkg + "/../../x", body: "x"})) },
		"absolute":                   func(w *world) { w.release(tgz(t, good, entry{name: "/etc/x", body: "x"})) },
		"a link":                     func(w *world) { w.release(tgz(t, good, entry{name: pkg + "/l", typ: tar.TypeSymlink})) },
		"a hard link":                func(w *world) { w.release(tgz(t, good, entry{name: pkg + "/l", typ: tar.TypeLink})) },
		"a subdirectory":             func(w *world) { w.release(tgz(t, good, entry{name: pkg + "/d/x", body: "x"})) },
		"the same file twice":        func(w *world) { w.release(tgz(t, good, good)) },
		"no installer":               func(w *world) { w.release(tgz(t, entry{name: pkg + "/x", body: "x"})) },
		"no archive":                 func(w *world) { delete(w.files, pkg+".tar.gz") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			spoil(w)
			err, st := w.apply(t, "v1.1.0")
			if err == nil || st == nil || st.State != "failed" || len(w.ran) != 0 {
				t.Fatalf("%v %+v ran %v", err, st, w.ran)
			}
		})
	}
}

func TestOnlyANewerVersionIsInstalled(t *testing.T) {
	for _, v := range []string{"v1.0.0", "v0.9.0", "1.0.0-rc1", "", "latest", "../../x", "v1.1.0/../..", "v1.1.0 ", "v1.1.0\nx", strings.Repeat("v1.1.0", 40)} {
		w := newWorld(t)
		if err, st := w.apply(t, v); err == nil || len(w.ran) != 0 || st.State != "failed" {
			t.Errorf("%q: %v ran %v", v, err, w.ran)
		}
	}
}

func TestTheServiceIsStartedAgainWhateverFails(t *testing.T) {
	for cmd, want := range map[string]string{"systemctl stop certsmith.service": "it broke", "sh ./install.sh": "previous one was started"} {
		w := newWorld(t)
		w.fail = cmd
		err, st := w.apply(t, "v1.1.0")
		if err == nil || !strings.Contains(st.Message, want) || w.ran[len(w.ran)-1] != "systemctl start certsmith.service" {
			t.Errorf("%s: %v %+v ran %v", cmd, err, st, w.ran)
		}
	}
	w := newWorld(t)
	_ = os.WriteFile(w.a.Backups, nil, 0o600) // a file where the backups should go
	if _, st := w.apply(t, "v1.1.0"); !strings.Contains(st.Message, "nothing was changed") || w.ran[len(w.ran)-1] != "systemctl start certsmith.service" {
		t.Errorf("%+v ran %v", st, w.ran)
	}
}

// The request's directory belongs to the daemon's account, which the updater does not trust.
func TestAHostileRequestIsRefused(t *testing.T) {
	for name, plant := range map[string]func(dir, req string){
		"a link to another file": func(dir, req string) {
			_ = os.WriteFile(dir+"-secret", []byte(`{"version":"v1.1.0"}`), 0o600)
			_ = os.Symlink(dir+"-secret", req)
		},
		"a pipe":      func(_, req string) { _ = syscall.Mkfifo(req, 0o600) },
		"a directory": func(_, req string) { _ = os.Mkdir(req, 0o700) },
		"rubbish":     func(_, req string) { _ = os.WriteFile(req, []byte("rubbish"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			_ = os.MkdirAll(filepath.Join(w.a.DataDir, "update"), 0o700)
			plant(w.a.DataDir, filepath.Join(w.a.DataDir, RequestName))
			done := make(chan error, 1)
			go func() { done <- w.a.Apply(context.Background()) }()
			select {
			case err := <-done:
				if err == nil || len(w.ran) != 0 {
					t.Errorf("%v ran %v", err, w.ran)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("it hangs")
			}
		})
	}
	// the directory itself replaced by a link out of the data directory
	w := newWorld(t)
	out := t.TempDir()
	_ = os.WriteFile(filepath.Join(out, "request"), []byte(`{"version":"v1.1.0"}`), 0o600)
	_ = os.Symlink(out, filepath.Join(w.a.DataDir, "update"))
	if err := w.a.Apply(context.Background()); err == nil || len(w.ran) != 0 {
		t.Error("a request outside the data directory was read")
	}
	if _, err := os.Stat(filepath.Join(out, "request")); err != nil {
		t.Error("a file outside the data directory was removed")
	}
}

func TestOldBackupsAreRemovedAndLinksAreNotFollowed(t *testing.T) {
	w := newWorld(t)
	_ = os.Symlink("/etc", filepath.Join(w.a.DataDir, "link"))
	_ = os.MkdirAll(w.a.Backups, 0o700)
	for _, n := range []string{"a", "b", "c", "d"} {
		p := filepath.Join(w.a.Backups, "before-0."+n+".tar.gz")
		_ = os.WriteFile(p, nil, 0o600)
		_ = os.Chtimes(p, time.Unix(1, 0), time.Unix(1, 0))
	}
	if err, _ := w.apply(t, "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if bs, _ := filepath.Glob(w.a.Backups + "/*"); len(bs) != keepBackups {
		t.Errorf("%v", bs)
	}
}

func TestTestBuildsAreOfferedOnlyWhenAsked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := `{"tag_name":"v1.2.0-rc2","prerelease":true,"html_url":"https://x/y"}`
		st := `{"tag_name":"v1.1.0","html_url":"https://x/y"}`
		if strings.HasSuffix(r.URL.Path, "/latest") {
			_, _ = w.Write([]byte(st))
			return
		}
		_, _ = w.Write([]byte(`[` + st + `,{"tag_name":"v9.9.9","draft":true},{"tag_name":"v1.2.0-rc1","prerelease":true},` + rc + `]`))
	}))
	defer srv.Close()
	c := New("o/r", "1.0.0")
	c.APIBase = srv.URL
	if i := c.Check(context.Background()); i.Latest != "v1.1.0" || len(c.Upcoming()) != 1 {
		t.Errorf("%+v %v", i, c.Upcoming())
	}
	c.SetTestBuilds(true)
	if c.Last().Available {
		t.Error("what was found before is still offered")
	}
	if i := c.Check(context.Background()); i.Latest != "v1.2.0-rc2" || !i.Available {
		t.Errorf("%+v", i)
	}
	c.SetTestBuilds(false)
	if i := c.Check(context.Background()); i.Latest != "v1.1.0" {
		t.Errorf("%+v", i)
	}
}
