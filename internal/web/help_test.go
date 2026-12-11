package web

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Readme is a page of its own with pictures. A moved or misspelt image would only show as a broken
// picture in a pop-up nobody tests, so check every link here.
func TestTheReadmePageAndAllItsImagesAreServed(t *testing.T) {
	ts, _ := newTestServer(t)
	get := func(path string) (int, string, http.Header) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	code, page, _ := get("/help.html")
	if code != 200 || !strings.Contains(page, "<title>CertSmith Readme</title>") {
		t.Fatalf("/help.html: %d", code)
	}
	imgs := regexp.MustCompile(`src="(help/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(imgs) < 8 {
		t.Fatalf("the Readme should carry screenshots, found %d", len(imgs))
	}
	for _, m := range imgs {
		code, body, h := get("/" + m[1])
		if code != 200 || len(body) < 2000 || !strings.HasPrefix(h.Get("Content-Type"), "image/") {
			t.Errorf("%s: status %d, %d bytes, type %q", m[1], code, len(body), h.Get("Content-Type"))
		}
	}
	// the anchors in the contents list point at sections that exist
	for _, a := range regexp.MustCompile(`href="#([a-z]+)"`).FindAllStringSubmatch(page, -1) {
		if !strings.Contains(page, `id="`+a[1]+`"`) {
			t.Errorf("contents entry #%s has no section", a[1])
		}
	}
	// none of it needs a session, and nothing in it is a secret
	if m := regexp.MustCompile(`\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b`).FindString(page); m != "" {
		t.Errorf("the Readme must not contain a private-range address, found %q", m)
	}
}

// uiSource reads a file of the web UI's source (web/src), for checks that its parts are in place.
func uiSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "src", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheHeaderHasTheReadmeButtonAndTheCertificatesPageAnExplainedCheckEndpointsButton(t *testing.T) {
	ts, _ := newTestServer(t)
	get := func(path string) string {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// the built bundle is what is served, and it carries the header buttons
	bundle := get("/assets/app.js")
	if !strings.Contains(bundle, "readme-btn") || !strings.Contains(bundle, "logout-btn") {
		t.Error("no Readme or Sign out button in the served bundle")
	}
	app, overview := uiSource(t, "App.tsx"), uiSource(t, "pages/overview.tsx")
	if !strings.Contains(app, `id="readme-btn"`) || strings.Contains(app, `id="probe-btn"`) {
		t.Error("the Readme button belongs in the header; Check endpoints belongs on the Certificates page")
	}
	m := regexp.MustCompile(`<Tip text="([^"]+)">\s*<Button id="probe-btn"`).FindStringSubmatch(overview)
	// short enough to read at a glance, and it says what is checked and that nothing changes
	if m == nil || len(m[1]) < 40 || len(m[1]) > 160 || !strings.Contains(m[1], "Changes nothing") || !strings.Contains(m[1], "certificate") {
		t.Errorf("the Check endpoints tooltip must explain what it does, briefly: %v", m)
	}
	// Tab goes username, password, repeat, OK: the Show button must not be a tab stop
	if !regexp.MustCompile(`function PasswordInput[\s\S]{0,999}tabIndex=\{-1\}`).MatchString(uiSource(t, "components/common.tsx")) {
		t.Error("the Show button on password fields must be skipped by the Tab key")
	}
	// Import is offered next to Let's Encrypt and EAB in the Add provider dialog
	if !strings.Contains(uiSource(t, "dialogs/provider.tsx"), `<NativeSelectOption value="import">Import an existing certificate`) {
		t.Error("the Add provider dialog must offer Import an existing certificate beside Let's Encrypt and EAB")
	}
	// importing lives on the providers page only: no import button on the Certificates page
	if strings.Contains(overview, "importForm(null") {
		t.Error("the Certificates page must not have its own Import certificate button")
	}
	// the row buttons of the providers tables sit against the right-hand edge
	providers := uiSource(t, "pages/providers.tsx")
	if strings.Count(providers, `className="act text-right`) < 2 {
		t.Error("the Edit buttons of the providers tables must be right-aligned in an 'act' cell")
	}
	if !strings.Contains(providers, `title="Imported certificates"`) {
		t.Error("the providers page must list imported certificates in their own section")
	}
	// the theme: chosen on the Settings page, applied before the page draws, and the CSS honours it
	css := uiSource(t, "index.css")
	if !strings.Contains(get("/"), `src="theme.js"`) || !strings.Contains(get("/theme.js"), "certsmith.theme") ||
		!strings.Contains(css, "@custom-variant dark") || !strings.Contains(css, ".dark {") {
		t.Error("the colour theme must be applied from theme.js and honoured by the stylesheet")
	}
	settings := uiSource(t, "pages/settings.tsx")
	for _, choice := range []string{`["light", "Light"]`, `["dark", "Dark"]`, `["system", "Follow system"]`} {
		if !strings.Contains(settings, choice) {
			t.Errorf("Settings must offer the theme choice %s", choice)
		}
	}
	// the private key can be downloaded for a manual import, behind the user's own password
	cert := uiSource(t, "dialogs/cert.tsx")
	for _, want := range []string{"export function exportForm(", `"/export"`, "Your password, to confirm"} {
		if !strings.Contains(cert, want) {
			t.Errorf("the certificate download dialog is incomplete: missing %q", want)
		}
	}
	// a FortiGate's ZTNA servers are discovered, chosen, and SSL VPN is switched off where it is gone
	target, panels := uiSource(t, "dialogs/target.tsx"), uiSource(t, "dialogs/target-panels.tsx")
	for _, want := range []string{"export function ZtnaPanel(", "Look for ZTNA servers", `"/api/discover-target"`} {
		if !strings.Contains(panels, want) {
			t.Errorf("the ZTNA panel is incomplete: missing %q", want)
		}
	}
	// the test button sits inline with the token, or in a block closed by a rule; ZTNA goes under the ticks
	for _, want := range []string{"SSL VPN was removed in FortiOS 7.6", `className="tokenrow"`, `className="testblock mb-4 border-b pb-4"`,
		`["ipsec_phase1", "uses", "fos_version", "ztna"].find(`, "slots.after![anchor] = <ZtnaPanel"} {
		if !strings.Contains(target, want) {
			t.Errorf("the target dialog layout is incomplete: missing %q", want)
		}
	}
	// a certificate that only needs putting on a device is "Action needed", not an error
	domain, bits := uiSource(t, "lib/domain.ts"), uiSource(t, "components/target-bits.tsx")
	if !strings.Contains(domain, "export function targetState(") || !strings.Contains(overview, "Action needed") ||
		!strings.Contains(overview, "needs a deployment or a manual import") {
		t.Error("a target that needs a deployment must be reported as action needed")
	}
	// a device installed by hand that serves an older certificate is not "serving a different cert" in red
	if !strings.Contains(bits, "not the current certificate") {
		t.Error("a manually installed device with an older certificate must say so in words, not as a fault")
	}
	// a device that is installed by hand says so, and has no Deploy button
	if !strings.Contains(domain, "export const isManual =") || !strings.Contains(bits, "import needed") {
		t.Error("the page must handle manually installed targets")
	}
	// an unreachable endpoint is explained in words, with the exact error kept underneath
	for _, want := range []string{"export function describeProbeError(", "No answer: the connection timed out", "refused the connection"} {
		if !strings.Contains(domain, want) {
			t.Errorf("the page must explain a failed endpoint check in words: missing %q", want)
		}
	}
	if !strings.Contains(bits, "export function DeploymentNotes(") {
		t.Error("deployment notes are missing")
	}
}
