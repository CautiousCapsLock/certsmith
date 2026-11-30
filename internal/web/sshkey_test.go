package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The setup commands name the helper's address and checksum: both have to be those of what is served.
func TestTheLinuxHelperIsServedAndTheUIOffersIt(t *testing.T) {
	ts, _ := newTestServer(t)
	get := func(path string) []byte {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
		return b
	}
	served := sha256.Sum256(get("/certsmith-install.sh"))
	own, _ := staticFS.ReadFile("static/certsmith-install.sh")
	if sum := sha256.Sum256(own); hex.EncodeToString(sum[:]) != hex.EncodeToString(served[:]) {
		t.Error("the helper served is not the one whose checksum is shown")
	}
	js := string(get("/app.js"))
	for _, want := range []string{"function sshKeyPanel(", "function confirmHostKey(", "'/api/ssh-key'", "sha256sum -c"} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %q", want)
		}
	}
	// making a key needs a signed-in user
	resp, err := http.Post(ts.URL+"/api/ssh-key", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Error("anyone could make a key")
	}
}

// The Readme button opens a window of its own straight away; the dialog is only for a blocked window.
func TestTheReadmeOpensInItsOwnWindow(t *testing.T) {
	ts, _ := newTestServer(t)
	resp, err := http.Get(ts.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	js := string(b)
	i := strings.Index(js, "function openReadme() {")
	if i < 0 {
		t.Fatal("openReadme must not be async: a browser only opens a window during the click")
	}
	if body := js[i : i+400]; !strings.Contains(body, "window.open('help.html'") || !strings.Contains(body, "else readmeDialog()") {
		t.Errorf("openReadme: %s", body)
	}
}
