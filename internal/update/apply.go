package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Updating from the web interface. The daemon is sandboxed and cannot replace itself: it leaves a request
// holding nothing but a version number, and systemd starts "certsmith apply-update" as root, which trusts
// nothing else the daemon could have written. It fetches that version from the repository it was built for,
// checks the signature, keeps a copy of the data, and runs the installer of the release.

const (
	RequestName = "update/request"                    // under the data directory
	StatusFile  = "/run/certsmith-update/status.json" // written by root, read by the daemon
	BackupDir   = "/var/backups/certsmith"            // only root can read it
	PathUnit    = "/etc/systemd/system/certsmith-update.path"
	keepBackups = 3
	maxArchive  = 256 << 20
)

// Request is what the daemon asks for.
type Request struct {
	Version string `json:"version"` // the release's tag
}

// Status is what the updater reports.
type Status struct {
	Version string    `json:"version"`
	State   string    `json:"state"` // working | done | failed
	Step    string    `json:"step"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

// ReadStatus is the latest status, or nil when there is none.
func ReadStatus(path string) *Status {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var s Status
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}

// WriteRequest leaves a request for the updater.
func WriteRequest(dataDir, version string) error {
	dir := filepath.Join(dataDir, filepath.Dir(RequestName))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(Request{Version: version})
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".request.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dataDir, RequestName))
}

// Applier carries out a request. It runs as root.
type Applier struct {
	DataDir, Status, Backups string
	Repo, Base, Arch         string
	Current                  string // the running version
	Key                      ed25519.PublicKey
	Client                   *http.Client
	Run                      func(ctx context.Context, dir, name string, args ...string) ([]byte, error) // a test hook
	Out                      io.Writer
}

func runCommand(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	return c.CombinedOutput()
}

func (a *Applier) report(version, state, step, msg string) {
	if a.Out != nil {
		fmt.Fprintln(a.Out, state+":", step, msg)
	}
	b, err := json.Marshal(Status{Version: version, State: state, Step: step, Message: msg, Time: time.Now()})
	if err != nil {
		return
	}
	tmp := a.Status + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Chmod(tmp, 0o644) // the umask may have narrowed it
		_ = os.Rename(tmp, a.Status)
	}
}

// takeRequest reads the request and removes it, so that it is carried out once. The directory belongs to the
// daemon's account, so nothing in it is trusted: paths cannot lead out of the data directory, and only an
// ordinary small file is read.
func (a *Applier) takeRequest() (Request, error) {
	var r Request
	root, err := os.OpenRoot(a.DataDir)
	if err != nil {
		return r, err
	}
	defer root.Close()
	f, err := root.OpenFile(RequestName, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if rerr := root.Remove(RequestName); rerr != nil && err == nil {
		err = rerr
	}
	if f != nil {
		defer f.Close()
	}
	if err != nil {
		return r, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return r, errors.New("the update request is not a file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, errors.New("the update request cannot be read")
	}
	return r, nil
}

// Apply carries out the waiting request.
func (a *Applier) Apply(ctx context.Context) error {
	if a.Run == nil {
		a.Run = runCommand
	}
	r, err := a.takeRequest()
	if err != nil {
		a.report("", "failed", "reading the request", err.Error())
		return err
	}
	shown := r.Version
	if !tagRe.MatchString(shown) || len(shown) > 64 {
		shown = ""
	}
	step := "checking the request"
	fail := func(err error) error { a.report(shown, "failed", step, err.Error()); return err }
	if shown == "" {
		return fail(errors.New("the update request names no version"))
	}
	if cmp, ok := Compare(r.Version, a.Current); !ok || cmp <= 0 {
		return fail(fmt.Errorf("%s is not newer than the installed %s", r.Version, a.Current))
	}
	work, err := os.MkdirTemp("", "certsmith-update-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(work)

	step = "downloading"
	a.report(shown, "working", step, "")
	dir, err := a.fetch(ctx, r.Version, work)
	if err != nil {
		return fail(err)
	}

	// CertSmith ends its running work before it stops; a copy of the data is taken while nothing writes to it
	step = "backing up"
	a.report(shown, "working", step, "")
	if out, err := a.Run(ctx, "/", "systemctl", "stop", "certsmith.service"); err != nil {
		a.start()
		return fail(fmt.Errorf("stop the service: %s", tail(out, err)))
	}
	backup, err := a.backup(r.Version)
	if err != nil {
		a.start()
		return fail(fmt.Errorf("nothing was changed, because the data could not be backed up: %w", err))
	}

	step = "installing"
	a.report(shown, "working", step, "")
	if out, err := a.Run(ctx, dir, "sh", "./install.sh"); err != nil {
		a.start()
		return fail(fmt.Errorf("the new version was not installed and the previous one was started again. A copy of the data from before is %s. %s", backup, tail(out, err)))
	}
	a.report(shown, "done", "", "Updated. A copy of the data from before is "+backup)
	return nil
}

// start makes sure the service runs, whatever went wrong. It has its own time: the update's may be over.
func (a *Applier) start() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := a.Run(ctx, "/", "systemctl", "start", "certsmith.service"); err != nil && a.Out != nil {
		fmt.Fprintln(a.Out, "start the service:", tail(out, err))
	}
}

func tail(out []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	s := strings.TrimSpace(strings.Join(lines, " / "))
	if s == "" {
		s = err.Error()
	}
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return strings.ToValidUTF8(s, "")
}

// ---- fetch and verify --------------------------------------------------------------------------

func (a *Applier) get(ctx context.Context, url string, limit int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "certsmith/"+a.Current)
	resp, err := a.Client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the release host: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the release host answered HTTP %d for %s", resp.StatusCode, filepath.Base(url))
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("%s is larger than expected", filepath.Base(url))
	}
	return err
}

// fetch downloads a release into work, verifies it, and unpacks it. Nothing is unpacked before the signature
// and the checksum are right.
func (a *Applier) fetch(ctx context.Context, tag, work string) (string, error) {
	if !repoRe.MatchString(a.Repo) {
		return "", errors.New("not a repository name")
	}
	v := strings.TrimPrefix(tag, "v")
	pkg := "certsmith-" + v + "-linux-" + a.Arch
	rel := strings.TrimRight(a.Base, "/") + "/" + a.Repo + "/releases/download/v" + v + "/"
	var sums, sig strings.Builder
	if err := a.get(ctx, rel+"SHA256SUMS", 64<<10, &sums); err != nil {
		return "", err
	}
	if err := a.get(ctx, rel+"SHA256SUMS.sig", 4<<10, &sig); err != nil {
		return "", fmt.Errorf("the release has no signature: %w", err)
	}
	if err := Verify(a.Key, []byte(sums.String()), []byte(sig.String())); err != nil {
		return "", err
	}
	want := ""
	for _, l := range strings.Split(sums.String(), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && strings.TrimPrefix(strings.TrimPrefix(f[1], "*"), "./") == pkg+".tar.gz" {
			want = f[0]
		}
	}
	if want == "" {
		return "", fmt.Errorf("the signed list does not have %s.tar.gz", pkg)
	}
	file, err := os.Create(filepath.Join(work, "release.tar.gz"))
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if err := a.get(ctx, rel+pkg+".tar.gz", maxArchive, io.MultiWriter(file, sum)); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		return "", errors.New("the download does not match the signed checksum")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	dir := filepath.Join(work, pkg)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := unpack(file, pkg, dir); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "install.sh")); err != nil {
		return "", errors.New("the release has no installer")
	}
	return dir, nil
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// unpack takes the ordinary files directly inside pkg/ and refuses anything else.
func unpack(r io.Reader, pkg, dir string) error {
	z, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	t := tar.NewReader(z)
	var total int64
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir && strings.TrimSuffix(name, "/") == pkg {
			continue
		}
		base, ok := strings.CutPrefix(name, pkg+"/")
		if !ok || h.Typeflag != tar.TypeReg || !plainName.MatchString(base) {
			return fmt.Errorf("the archive holds something unexpected: %q", h.Name)
		}
		if total += h.Size; total > 2*maxArchive {
			return errors.New("the archive is larger than expected")
		}
		f, err := os.OpenFile(filepath.Join(dir, base), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		_, err = io.CopyN(f, t, h.Size)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}

// ---- backup ------------------------------------------------------------------------------------

// backup keeps a copy of the data directory, which holds keys: only root can read it.
func (a *Applier) backup(tag string) (string, error) {
	if err := os.MkdirAll(a.Backups, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(a.Backups, "before-"+strings.TrimPrefix(tag, "v")+"-"+time.Now().UTC().Format("20060102-150405")+".tar.gz")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	err = archive(f, a.DataDir)
	if cerr := f.Sync(); err == nil {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(a.Backups, "before-*.tar.gz"))
	sort.Slice(old, func(i, j int) bool { return mtime(old[i]).After(mtime(old[j])) })
	for i, p := range old {
		if i >= keepBackups && p != path {
			_ = os.Remove(p)
		}
	}
	return path, nil
}

func mtime(p string) time.Time {
	st, err := os.Stat(p)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// archive writes the files and directories under dir, with their owners and modes. Links and special files
// are left out: CertSmith makes none.
func archive(w io.Writer, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	z := gzip.NewWriter(w)
	t := tar.NewWriter(z)
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() != d.IsDir() || (!st.IsDir() && !st.Mode().IsRegular()) {
			return nil
		}
		h, err := tar.FileInfoHeader(st, "")
		if err != nil {
			return err
		}
		h.Name = p
		if st.IsDir() {
			h.Name += "/"
		}
		if err := t.WriteHeader(h); err != nil {
			return err
		}
		if st.IsDir() {
			return nil
		}
		_, err = io.CopyN(t, f, st.Size())
		return err
	})
	if cerr := t.Close(); err == nil {
		err = cerr
	}
	if cerr := z.Close(); err == nil {
		err = cerr
	}
	return err
}
