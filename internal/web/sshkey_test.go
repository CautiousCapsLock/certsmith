package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestAnSSHKeyIsAnsweredSealedAndOnlyToASignedInUser(t *testing.T) {
	srv, ws := newTestServer(t)
	if code, _, _ := call(t, newClient(), "POST", srv.URL+"/api/ssh-key", map[string]string{}, false, nil); code == 200 {
		t.Error("anyone could make a key")
	}
	c := newClient()
	if code, body, _ := call(t, c, "POST", srv.URL+"/api/setup", map[string]string{"username": "admin", "password": "correct horse battery"}, false, nil); code != 200 {
		t.Fatal(code, body)
	}
	code, body, _ := call(t, c, "POST", srv.URL+"/api/ssh-key", map[string]string{}, false, nil)
	var k map[string]string
	_ = json.Unmarshal([]byte(body), &k)
	if code != 200 || strings.Contains(body, "BEGIN") || !strings.HasPrefix(k["public_key"], "ssh-ed25519 ") {
		t.Fatal(code, body)
	}
	if open, err := ws.Box.Unseal(k["private_key"]); err != nil || !strings.Contains(open, "OPENSSH PRIVATE KEY") || ws.Box.Seal(k["private_key"]) != k["private_key"] {
		t.Fatal("the key must come sealed, and be stored as it came")
	}
}

// The Readme button opens a window of its own straight away; the dialog is only for a blocked window.
func TestTheReadmeOpensInItsOwnWindowAndTheLinuxPanelsAreThere(t *testing.T) {
	ts, _ := newTestServer(t)
	resp, err := http.Get(ts.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	js := string(b)
	i := strings.Index(js, "\nfunction openReadme() {")
	if i < 0 {
		t.Fatal("openReadme must not be async: a browser only opens a window during the click")
	}
	if body := js[i : i+400]; !strings.Contains(body, "window.open('help.html'") || !strings.Contains(body, "else readmeDialog()") {
		t.Errorf("openReadme: %s", body)
	}
	for _, want := range []string{"function sshKeyPanel(", "function confirmHostKey(", "function bindingsPanel(", "'/api/ssh-key'"} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %q", want)
		}
	}
}
