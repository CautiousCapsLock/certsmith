package targets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// maxUsedBy is how many virtual servers are named for one certificate group in discovery.
const maxUsedBy = 50

func init() { plugin.RegisterTarget(fortiADC{}) }

// fortiADC uploads the certificate and points members of local certificate groups at it. A virtual server's
// client SSL profile names a group, so every virtual server using a ticked group changes at once, and no
// profile or virtual server is edited.
type fortiADC struct{}

// The FortiADC REST API as used here, in one place: the paths and field names are those of Fortinet's own
// integrations; anything a firmware version answers differently is corrected here.
const (
	adcLogin       = "/api/user/login"
	adcUpload      = "/api/upload/certificate_local"
	adcCerts       = "/api/system_certificate_local"
	adcGroups      = "/api/system_certificate_local_cert_group"
	adcMembers     = "/api/system_certificate_local_cert_group_child_group_member"
	adcProfiles    = "/api/load_balance_client_ssl_profile"
	adcVirtuals    = "/api/load_balance_virtual_server"
	adcMemberCert  = "local_cert"
	adcProfileCert = "local_certificate_group"
	adcVSProfile   = "client_ssl_profile"
)

func (fortiADC) Descriptor() plugin.Descriptor {
	fields := connFields("443", "e.g. adc1.lab.example, as you browse to it")
	fields = append(fields,
		plugin.Field{Key: "username", Label: "Admin account", Type: "text", Required: true,
			Help: "An administrator with read-write access to System and Load Balance, ideally used only by CertSmith."},
		plugin.Field{Key: "password", Label: "Password", Type: "password", Required: true, Secret: true},
		plugin.Field{Key: "vdom", Label: "VDOM", Type: "text", Default: "root", Advanced: true},
		plugin.Field{Key: "cert_prefix", Label: "Certificate name prefix", Type: "text", Default: "certsmith", Required: true, Advanced: true},
		plugin.Field{Key: "bindings", Type: "hidden"},
		verifyField,
	)
	return plugin.Descriptor{
		Kind: "fortiadc", Vendor: "Fortinet", Label: "FortiADC (certificate groups)", Discover: true,
		Help: "Uploads the certificate and points the members of the certificate groups you tick at it. Every virtual server " +
			"whose client SSL profile uses a ticked group serves the new certificate; nothing else is edited.",
		Fields: append(fields, tlsFields...),
		Calls: []plugin.CallDoc{
			{Op: "test", Method: "POST", Path: adcLogin, Purpose: "Signs in with the account and password."},
			{Op: "test", Method: "GET", Path: adcGroups, Purpose: "Lists the certificate groups."},
			{Op: "test", Method: "GET", Path: adcMembers, Purpose: "Lists each group's members and the certificate each uses."},
			{Op: "test", Method: "GET", Path: adcProfiles, Purpose: "Reads which client SSL profile uses which group, to show where each group is used."},
			{Op: "test", Method: "GET", Path: adcVirtuals, Purpose: "Reads which virtual server uses which profile, for the same reason."},
			{Op: "deploy", Method: "POST", Path: adcLogin, Purpose: "Signs in."},
			{Op: "deploy", Method: "GET", Path: adcMembers, Purpose: "Reads each ticked member before changing it, to be able to put it back."},
			{Op: "deploy", Method: "GET", Path: adcCerts, Purpose: "Lists the local certificates: whether this one is there already, and which older CertSmith ones there are."},
			{Op: "deploy", Method: "POST", Path: adcUpload, Changes: true, When: "the certificate is not on the device yet",
				Purpose: "Uploads the certificate, its chain and key as a PKCS#12 file under a dated CertSmith name."},
			{Op: "deploy", Method: "PUT", Path: adcMembers, Changes: true,
				Purpose: "Points the ticked member at the new certificate; on failure, points every changed member back."},
			{Op: "deploy", Method: "DELETE", Path: adcCerts, Changes: true, When: "older CertSmith certificates beyond the number kept are not in use",
				Purpose: "Removes them."},
		},
	}
}

func (fortiADC) APIEndpoint(cfg map[string]string) string { return hostPort(cfg, "443") }

type adcClient struct {
	*jsonClient
	vdom string
}

// adcFailure reads FortiADC's own verdict: a negative number, or a status of "Failed", means it refused.
func adcFailure(raw []byte) (string, bool) {
	var r struct {
		Status  string `json:"status"`
		Payload any    `json:"payload"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return "", false
	}
	if n, ok := r.Payload.(float64); ok && n < 0 {
		return fmt.Sprintf("FortiADC error %v", n), true
	}
	if strings.EqualFold(r.Status, "failed") {
		if s, ok := r.Payload.(string); ok && s != "" {
			return s, true
		}
		return "FortiADC refused the request", true
	}
	return "", false
}

func newADCClient(ctx context.Context, cfg map[string]string) (*adcClient, error) {
	hp := hostPort(cfg, "443")
	hc, err := httpClient(hp, cfg, 60*time.Second)
	if err != nil {
		return nil, err
	}
	vdom := strings.TrimSpace(cfg["vdom"])
	if vdom == "" {
		vdom = "root"
	}
	c := &adcClient{jsonClient: &jsonClient{base: "https://" + hp, hc: hc, failed: adcFailure}, vdom: vdom}
	var tok struct {
		Token string `json:"token"`
	}
	if err := c.json(ctx, http.MethodPost, adcLogin, nil, map[string]string{"username": cfg["username"], "password": cfg["password"]}, &tok); err != nil {
		var ae *apiError
		if asAPIError(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden) {
			return nil, fmt.Errorf("FortiADC did not accept the account and password (HTTP %d)", ae.Status)
		}
		return nil, err
	}
	if tok.Token == "" {
		return nil, errors.New("FortiADC accepted the sign-in but sent no token")
	}
	c.sign = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok.Token) }
	return c, nil
}

func (c *adcClient) q(kv ...string) url.Values {
	q := url.Values{"vdom": {c.vdom}}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return q
}

func (c *adcClient) list(ctx context.Context, path string, q url.Values) ([]map[string]any, error) {
	var r struct {
		Payload []map[string]any `json:"payload"`
	}
	if err := c.json(ctx, http.MethodGet, path, q, nil, &r); err != nil {
		return nil, err
	}
	return r.Payload, nil
}

func (c *adcClient) members(ctx context.Context, group string) ([]map[string]any, error) {
	return c.list(ctx, adcMembers, c.q("pkey", group))
}

func (fortiADC) Test(ctx context.Context, cfg map[string]string) (string, error) {
	c, err := newADCClient(ctx, cfg)
	if err != nil {
		return "", err
	}
	groups, err := c.list(ctx, adcGroups, c.q())
	if err != nil {
		return "", fmt.Errorf("signed in, but the certificate groups cannot be read: %w", err)
	}
	return fmt.Sprintf("signed in; %d certificate group(s) in VDOM %s", len(groups), c.vdom), nil
}

func (fortiADC) Discover(ctx context.Context, cfg map[string]string) (any, error) {
	c, err := newADCClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	groups, err := c.list(ctx, adcGroups, c.q())
	if err != nil {
		return nil, err
	}
	res := &deviceFound{System: "FortiADC, VDOM " + c.vdom, Rows: []deviceRow{}, Notes: []string{}}
	// where each group is used, for the reader: group -> profiles -> virtual servers
	usedBy := map[string][]string{}
	if profiles, err := c.list(ctx, adcProfiles, c.q()); err == nil {
		byProfile := map[string][]string{}
		if vss, err := c.list(ctx, adcVirtuals, c.q()); err == nil {
			for _, v := range vss {
				if p := str(v, adcVSProfile); p != "" && len(byProfile[p]) < maxUsedBy {
					byProfile[p] = append(byProfile[p], str(v, "mkey", "name"))
				}
			}
		}
		for _, p := range profiles {
			if g := str(p, adcProfileCert); g != "" {
				names := byProfile[str(p, "mkey", "name")]
				if len(names) == 0 {
					names = []string{"profile " + str(p, "mkey", "name") + " (no virtual server)"}
				}
				// only shown to the reader, so a short list is enough: a device that sends many
				// profiles and servers must not make this grow as their product
				if room := maxUsedBy - len(usedBy[g]); room > 0 {
					usedBy[g] = append(usedBy[g], names[:min(room, len(names))]...)
				}
			}
		}
	} else {
		res.Notes = append(res.Notes, "Which virtual servers use each group could not be read: "+err.Error())
	}
	for _, g := range groups {
		name := str(g, "mkey", "name")
		ms, err := c.members(ctx, name)
		if err != nil {
			res.Notes = append(res.Notes, "Group "+name+": "+err.Error())
			continue
		}
		for _, m := range ms {
			id := str(m, "mkey", "id")
			cert := str(m, adcMemberCert)
			where := "Group " + name
			if len(ms) > 1 {
				where += ", member " + id
				if strings.EqualFold(str(m, "default"), "enable") {
					where += " (default)"
				}
			}
			row := deviceRow{Group: "Certificate groups", Where: where, Files: []string{cert}, Rules: []string{},
				Value: &devRef{ID: "member|" + name + "|" + id, Kind: "member", Parent: name, Member: id, Where: where}}
			if u := usedBy[name]; len(u) > 0 {
				row.Subject = "used by " + strings.Join(u, ", ")
			} else {
				row.Subject = "not used by any client SSL profile"
			}
			res.Rows = append(res.Rows, row)
		}
	}
	if len(groups) == 0 {
		res.Notes = append(res.Notes, "There are no local certificate groups. Make one (System, Certificate, Local Certificate Group), use it in the virtual servers' client SSL profile, then look again.")
	}
	return res, nil
}

func (fortiADC) Deploy(ctx context.Context, cfg map[string]string, b *plugin.Bundle) (string, error) {
	refs, err := chosenRefs(cfg)
	if err != nil {
		return "", err
	}
	prefix := strings.TrimSpace(cfg["cert_prefix"])
	if prefix == "" {
		prefix = "certsmith"
	}
	name := certName(prefix, b, 60)
	c, err := newADCClient(ctx, cfg)
	if err != nil {
		return "", err
	}
	// everything ticked is read first: nothing is changed unless all of it is still there
	type change struct {
		ref    devRef
		before map[string]any
	}
	var changes []change
	for _, r := range refs {
		if r.Kind != "member" {
			return "", fmt.Errorf("%s is not a certificate group member", r.Where)
		}
		ms, err := c.members(ctx, r.Parent)
		if err != nil {
			return "", fmt.Errorf("%s: %w", r.Where, err)
		}
		var found map[string]any
		for _, m := range ms {
			if str(m, "mkey", "id") == r.Member {
				found = m
			}
		}
		if found == nil {
			return "", fmt.Errorf("%s is no longer on the device: look at the device again", r.Where)
		}
		changes = append(changes, change{r, found})
	}

	certs, err := c.list(ctx, adcCerts, c.q())
	if err != nil {
		return "", err
	}
	var names []string
	have := false
	for _, ce := range certs {
		n := str(ce, "mkey", "name")
		names = append(names, n)
		have = have || n == name
	}
	if !have {
		key, err := parseKey(b.KeyPEM)
		if err != nil {
			return "", err
		}
		pw := randomPassword()
		p12, err := pkcs12.Modern.Encode(key, b.Leaf, chainCerts(b.ChainPEM), pw)
		if err != nil {
			return "", fmt.Errorf("build pkcs12: %w", err)
		}
		fields := map[string]string{"mkey": name, "vdom": c.vdom, "type": "PKCS12", "passwd": pw}
		if err := c.upload(ctx, adcUpload, c.q(), fields, []formFile{{"cert", name + ".p12", p12}}, nil); err != nil {
			return "", fmt.Errorf("upload: %w", err)
		}
	}

	var done []change
	undo := func(cause error) (string, error) {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for i := len(done) - 1; i >= 0; i-- {
			if err := c.json(uctx, http.MethodPut, adcMembers, c.q("pkey", done[i].ref.Parent, "mkey", done[i].ref.Member), done[i].before, nil); err != nil {
				cause = fmt.Errorf("%w; and %s could NOT be put back: %v", cause, done[i].ref.Where, err)
			}
		}
		if len(done) > 0 {
			cause = fmt.Errorf("%w (the changed members were put back)", cause)
		}
		return "", cause
	}
	var report []string
	for _, ch := range changes {
		if str(ch.before, adcMemberCert) == name {
			report = append(report, ch.ref.Where+" already current")
			continue
		}
		want := map[string]any{}
		for k, v := range ch.before {
			want[k] = v
		}
		want[adcMemberCert] = name
		done = append(done, ch)
		if err := c.json(ctx, http.MethodPut, adcMembers, c.q("pkey", ch.ref.Parent, "mkey", ch.ref.Member), want, nil); err != nil {
			return undo(fmt.Errorf("%s: %w", ch.ref.Where, err))
		}
		// read back: a device that answers yes and changes nothing must not pass
		ms, err := c.members(ctx, ch.ref.Parent)
		ok := false
		for _, m := range ms {
			ok = ok || (str(m, "mkey", "id") == ch.ref.Member && str(m, adcMemberCert) == name)
		}
		if err != nil || !ok {
			return undo(fmt.Errorf("%s does not use the new certificate after the change", ch.ref.Where))
		}
		report = append(report, ch.ref.Where+" updated")
	}

	// older CertSmith certificates beyond the ones kept; the device refuses to remove one still in use
	deleted, keep := 0, plugin.KeepOld(cfg)
	for i, n := range pruneOrder(names, prefix, name) {
		if i >= keep && c.json(ctx, http.MethodDelete, adcCerts, c.q("mkey", n), nil, nil) == nil {
			deleted++
		}
	}
	verb := "uploaded as"
	if have {
		verb = "already on the device as"
	}
	return fmt.Sprintf("%s %s; %s; removed %d old certificate(s)", verb, name, strings.Join(report, ", "), deleted), nil
}
