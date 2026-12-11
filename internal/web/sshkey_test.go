package web

import (
	"encoding/json"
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
	js := uiSource(t, "pages/readme.tsx")
	i := strings.Index(js, "\nexport function openReadme() {")
	if i < 0 {
		t.Fatal("openReadme must not be async: a browser only opens a window during the click")
	}
	if body := js[i : i+400]; !strings.Contains(body, `window.open("help.html"`) || !strings.Contains(body, "else readmeDialog()") {
		t.Errorf("openReadme: %s", body)
	}
	panels := uiSource(t, "dialogs/target-panels.tsx")
	for _, want := range []string{"export function SshKeyPanel(", "export function BindingsPanel(", `"/api/ssh-key"`} {
		if !strings.Contains(panels, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(uiSource(t, "dialogs/trust.tsx"), "export function confirmHostKey(") {
		t.Error("missing confirmHostKey")
	}
}
