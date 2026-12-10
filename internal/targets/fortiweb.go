package targets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

func init() { plugin.RegisterTarget(fortiWeb{}) }

// fortiWeb uploads the certificate as a local certificate under a new name, then points the ticked server
// policies and SNI entries at it. A policy that used FortiWeb's own Let's Encrypt certificate is switched to
// the local one: FortiWeb will not hold two ACME certificates for one name, and a local one avoids that.
type fortiWeb struct{}

// The FortiWeb REST API (v2.0) as used here, in one place.
const (
	fwbCerts      = "/api/v2.0/cmdb/system/certificate.local"
	fwbImport     = "/api/v2.0/system/certificate.local.import_certificate"
	fwbPolicies   = "/api/v2.0/cmdb/server-policy/policy"
	fwbSNI        = "/api/v2.0/cmdb/system/certificate.sni"
	fwbSNIMembers = "/api/v2.0/cmdb/system/certificate.sni/members"
)

func (fortiWeb) Descriptor() plugin.Descriptor {
	fields := connFields("443", "e.g. waf1.lab.example, as you browse to it")
	fields = append(fields,
		plugin.Field{Key: "username", Label: "Admin account", Type: "text", Required: true,
			Help: "An administrator with read-write access to Server Policy and System, ideally used only by CertSmith. Add this server's address to its Trusted Hosts."},
		plugin.Field{Key: "password", Label: "Password", Type: "password", Required: true, Secret: true},
		plugin.Field{Key: "vdom", Label: "ADOM / VDOM", Type: "text", Default: "root", Advanced: true},
		plugin.Field{Key: "cert_prefix", Label: "Certificate name prefix", Type: "text", Default: "certsmith", Required: true, Advanced: true},
		plugin.Field{Key: "bindings", Type: "hidden"},
		verifyField,
	)
	return plugin.Descriptor{
		Kind: "fortiweb", Vendor: "Fortinet", Label: "FortiWeb (server policies and SNI)", Discover: true,
		Help: "Uploads the certificate under a new name and points the server policies and SNI entries you tick at it. " +
			"A policy that used FortiWeb's own Let's Encrypt certificate is switched to this one.",
		Fields: append(fields, tlsFields...),
		Calls: []plugin.CallDoc{
			{Op: "test", Method: "GET", Path: fwbCerts, Purpose: "Signs in (each request carries the account) and lists the local certificates."},
			{Op: "test", Method: "GET", Path: fwbPolicies, Purpose: "Lists the server policies and the certificate each uses."},
			{Op: "test", Method: "GET", Path: fwbSNI, Purpose: "Lists the SNI groups."},
			{Op: "test", Method: "GET", Path: fwbSNIMembers, Purpose: "Lists each SNI group's domains and their certificates."},
			{Op: "deploy", Method: "GET", Path: fwbPolicies, Purpose: "Reads each ticked policy before changing it, to be able to put it back."},
			{Op: "deploy", Method: "GET", Path: fwbSNIMembers, Purpose: "Reads each ticked SNI entry before changing it."},
			{Op: "deploy", Method: "GET", Path: fwbCerts, Purpose: "Lists the local certificates, before and after the upload, and the older CertSmith ones."},
			{Op: "deploy", Method: "POST", Path: fwbImport, Changes: true, When: "the certificate is not on the device yet",
				Purpose: "Uploads the certificate with its chain, and the key, as a local certificate."},
			{Op: "deploy", Method: "PUT", Path: fwbPolicies, Changes: true,
				Purpose: "Points the ticked policy at the new certificate (and off FortiWeb's own Let's Encrypt one); on failure, puts it back."},
			{Op: "deploy", Method: "PUT", Path: fwbSNIMembers, Changes: true,
				Purpose: "Points the ticked SNI entry at the new certificate; on failure, puts it back."},
			{Op: "deploy", Method: "DELETE", Path: fwbCerts, Changes: true, When: "older CertSmith certificates beyond the number kept are not in use",
				Purpose: "Removes them. FortiWeb refuses to remove one that is still in use."},
		},
	}
}

func (fortiWeb) APIEndpoint(cfg map[string]string) string { return hostPort(cfg, "443") }

// fwbFailure reads FortiWeb's verdict, which can come inside an answer of HTTP 200: an errcode other than 0.
func fwbFailure(raw []byte) (string, bool) {
	var r struct {
		Results json.RawMessage `json:"results"`
	}
	if json.Unmarshal(raw, &r) != nil || len(r.Results) == 0 {
		return "", false
	}
	var e struct {
		Errcode any    `json:"errcode"`
		Message string `json:"message"`
	}
	if json.Unmarshal(r.Results, &e) != nil || e.Errcode == nil {
		return "", false
	}
	code := fmt.Sprintf("%v", e.Errcode)
	if code == "0" {
		return "", false
	}
	if e.Message != "" {
		return fmt.Sprintf("FortiWeb error %s: %s", code, e.Message), true
	}
	return "FortiWeb error " + code, true
}

type fwbClient struct {
	*jsonClient
	vdom string
}

func newFWBClient(cfg map[string]string) (*fwbClient, error) {
	hp := hostPort(cfg, "443")
	hc, err := httpClient(hp, cfg, 60*time.Second)
	if err != nil {
		return nil, err
	}
	vdom := strings.TrimSpace(cfg["vdom"])
	if vdom == "" {
		vdom = "root"
	}
	// FortiWeb takes the account with every request: base64 of a small JSON object
	auth, _ := json.Marshal(map[string]string{"username": cfg["username"], "password": cfg["password"], "vdom": vdom})
	token := base64.StdEncoding.EncodeToString(auth)
	return &fwbClient{jsonClient: &jsonClient{base: "https://" + hp, hc: hc, failed: fwbFailure,
		sign: func(r *http.Request) { r.Header.Set("Authorization", token) }}, vdom: vdom}, nil
}

func (c *fwbClient) list(ctx context.Context, path string, q url.Values) ([]map[string]any, error) {
	var r struct {
		Results json.RawMessage `json:"results"`
	}
	if err := c.json(ctx, http.MethodGet, path, q, nil, &r); err != nil {
		var ae *apiError
		// a missing object is answered with HTTP 500 and error -3
		if asAPIError(err, &ae) && strings.Contains(ae.Msg, "-3") {
			return nil, nil
		}
		return nil, err
	}
	var many []map[string]any
	if json.Unmarshal(r.Results, &many) == nil {
		return many, nil
	}
	var one map[string]any
	if json.Unmarshal(r.Results, &one) == nil && len(one) > 0 {
		return []map[string]any{one}, nil
	}
	return nil, nil
}

func (c *fwbClient) one(ctx context.Context, path string, q url.Values, match func(map[string]any) bool) (map[string]any, error) {
	all, err := c.list(ctx, path, q)
	if err != nil {
		return nil, err
	}
	for _, o := range all {
		if match(o) {
			return o, nil
		}
	}
	return nil, nil
}

// put writes an object back whole, as FortiWeb wants, without the fields it only reports.
func (c *fwbClient) put(ctx context.Context, path string, q url.Values, obj map[string]any) error {
	data := map[string]any{}
	for k, v := range obj {
		if strings.HasPrefix(k, "q_") || strings.HasPrefix(k, "can_") || k == "id" && q.Get("sub_mkey") == "" {
			continue
		}
		data[k] = v
	}
	return c.json(ctx, http.MethodPut, path, q, map[string]any{"data": data}, nil)
}

func (c *fwbClient) certNames(ctx context.Context) ([]string, error) {
	all, err := c.list(ctx, fwbCerts, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ce := range all {
		out = append(out, str(ce, "name", "mkey"))
	}
	return out, nil
}

func (fortiWeb) Test(ctx context.Context, cfg map[string]string) (string, error) {
	c, err := newFWBClient(cfg)
	if err != nil {
		return "", err
	}
	names, err := c.certNames(ctx)
	if err != nil {
		var ae *apiError
		if asAPIError(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden) {
			return "", fmt.Errorf("FortiWeb did not accept the account (HTTP %d): check the password, and that this server's address is in the account's Trusted Hosts", ae.Status)
		}
		return "", err
	}
	return fmt.Sprintf("signed in; %d local certificate(s)", len(names)), nil
}

func fwbOwnACME(o map[string]any) bool {
	return strings.EqualFold(str(o, "certificate-type"), "enable")
}

func (fortiWeb) Discover(ctx context.Context, cfg map[string]string) (any, error) {
	c, err := newFWBClient(cfg)
	if err != nil {
		return nil, err
	}
	policies, err := c.list(ctx, fwbPolicies, nil)
	if err != nil {
		return nil, err
	}
	res := &deviceFound{System: "FortiWeb, " + c.vdom, Rows: []deviceRow{}, Notes: []string{}}
	sniUsedBy := map[string][]string{}
	for _, p := range policies {
		name := str(p, "name", "mkey")
		cert := str(p, "certificate")
		if fwbOwnACME(p) {
			cert = "FortiWeb's own Let's Encrypt certificate"
		}
		if strings.EqualFold(str(p, "sni"), "enable") && str(p, "sni-certificate") != "" {
			sniUsedBy[str(p, "sni-certificate")] = append(sniUsedBy[str(p, "sni-certificate")], name)
		}
		if cert == "" {
			continue // a policy without HTTPS has no certificate to replace
		}
		row := deviceRow{Group: "Server policies", Where: "Policy " + name, Files: []string{cert}, Rules: []string{},
			Value: &devRef{ID: "policy|" + name, Kind: "policy", Parent: name, Where: "Policy " + name}}
		if strings.EqualFold(str(p, "multi-certificate"), "enable") {
			row.Why = "It uses multiple certificates, which CertSmith does not replace yet."
			row.Value = nil
		}
		res.Rows = append(res.Rows, row)
	}
	groups, err := c.list(ctx, fwbSNI, nil)
	if err != nil {
		res.Notes = append(res.Notes, "The SNI groups could not be read: "+err.Error())
	}
	for _, g := range groups {
		gname := str(g, "name", "mkey")
		members, err := c.list(ctx, fwbSNIMembers, url.Values{"mkey": {gname}})
		if err != nil {
			res.Notes = append(res.Notes, "SNI group "+gname+": "+err.Error())
			continue
		}
		for _, m := range members {
			id, dom := str(m, "id", "mkey"), str(m, "domain")
			cert := str(m, "local-cert")
			if fwbOwnACME(m) {
				cert = "FortiWeb's own Let's Encrypt certificate"
			}
			where := "SNI " + gname + ": " + dom
			row := deviceRow{Group: "SNI", Where: where, Name: dom, Files: []string{cert}, Rules: []string{},
				Value: &devRef{ID: "sni|" + gname + "|" + id, Kind: "sni", Parent: gname, Member: id, Where: where}}
			if len(sniUsedBy[gname]) == 0 {
				row.Subject = "not used by any policy"
			}
			res.Rows = append(res.Rows, row)
		}
	}
	sort.SliceStable(res.Rows, func(i, j int) bool { return res.Rows[i].Group > res.Rows[j].Group })
	if len(res.Rows) == 0 {
		res.Notes = append(res.Notes, "No server policy or SNI entry uses a certificate.")
	}
	return res, nil
}

func (fortiWeb) Deploy(ctx context.Context, cfg map[string]string, b *plugin.Bundle) (string, error) {
	refs, err := chosenRefs(cfg)
	if err != nil {
		return "", err
	}
	prefix := strings.TrimSpace(cfg["cert_prefix"])
	if prefix == "" {
		prefix = "certsmith"
	}
	name := certName(prefix, b, 60)
	c, err := newFWBClient(cfg)
	if err != nil {
		return "", err
	}
	type change struct {
		ref    devRef
		path   string
		q      url.Values
		before map[string]any
		field  string
	}
	var changes []change
	for _, r := range refs {
		ch := change{ref: r}
		switch r.Kind {
		case "policy":
			ch.path, ch.q, ch.field = fwbPolicies, url.Values{"mkey": {r.Parent}}, "certificate"
			ch.before, err = c.one(ctx, fwbPolicies, nil, func(o map[string]any) bool { return str(o, "name", "mkey") == r.Parent })
		case "sni":
			ch.path, ch.q, ch.field = fwbSNIMembers, url.Values{"mkey": {r.Parent}, "sub_mkey": {r.Member}}, "local-cert"
			ch.before, err = c.one(ctx, fwbSNIMembers, url.Values{"mkey": {r.Parent}}, func(o map[string]any) bool { return str(o, "id", "mkey") == r.Member })
		default:
			return "", fmt.Errorf("%s is not a server policy or SNI entry", r.Where)
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", r.Where, err)
		}
		if ch.before == nil {
			return "", fmt.Errorf("%s is no longer on the device: look at the device again", r.Where)
		}
		changes = append(changes, ch)
	}

	before, err := c.certNames(ctx)
	if err != nil {
		return "", err
	}
	have := false
	for _, n := range before {
		have = have || n == name
	}
	existed := have
	if !have {
		fields := map[string]string{"type": "certificate", "hsm": "undefined", "password": "undefined"}
		files := []formFile{{"certificateFile", name + ".crt", b.FullChain}, {"keyFile", name + ".key", b.KeyPEM}}
		if err := c.upload(ctx, fwbImport, nil, fields, files, nil); err != nil {
			return "", fmt.Errorf("upload: %w", err)
		}
		after, err := c.certNames(ctx)
		if err != nil {
			return "", err
		}
		// FortiWeb names the certificate from the file; any other name is renamed to ours
		have = false
		var added []string
		old := map[string]bool{}
		for _, n := range before {
			old[n] = true
		}
		for _, n := range after {
			have = have || n == name
			if !old[n] {
				added = append(added, n)
			}
		}
		switch {
		case have:
		case len(added) == 1:
			name = added[0]
		default:
			return "", errors.New("the certificate was uploaded but cannot be found on the device under any one name")
		}
		before = after
	}

	var done []change
	undo := func(cause error) (string, error) {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for i := len(done) - 1; i >= 0; i-- {
			if err := c.put(uctx, done[i].path, done[i].q, done[i].before); err != nil {
				cause = fmt.Errorf("%w; and %s could NOT be put back: %v", cause, done[i].ref.Where, err)
			}
		}
		if len(done) > 0 {
			cause = fmt.Errorf("%w (the changed entries were put back)", cause)
		}
		return "", cause
	}
	var report []string
	for _, ch := range changes {
		if str(ch.before, ch.field) == name && !fwbOwnACME(ch.before) {
			report = append(report, ch.ref.Where+" already current")
			continue
		}
		want := map[string]any{}
		for k, v := range ch.before {
			want[k] = v
		}
		want[ch.field] = name
		note := ""
		if fwbOwnACME(ch.before) {
			want["certificate-type"] = "disable"
			note = " (was FortiWeb's own Let's Encrypt certificate)"
		}
		done = append(done, ch)
		if err := c.put(ctx, ch.path, ch.q, want); err != nil {
			return undo(fmt.Errorf("%s: %w", ch.ref.Where, err))
		}
		// read back: what FortiWeb keeps is what counts
		var got map[string]any
		if ch.ref.Kind == "policy" {
			got, err = c.one(ctx, fwbPolicies, nil, func(o map[string]any) bool { return str(o, "name", "mkey") == ch.ref.Parent })
		} else {
			got, err = c.one(ctx, fwbSNIMembers, url.Values{"mkey": {ch.ref.Parent}}, func(o map[string]any) bool { return str(o, "id", "mkey") == ch.ref.Member })
		}
		if err != nil || got == nil || str(got, ch.field) != name || fwbOwnACME(got) {
			return undo(fmt.Errorf("%s does not use the new certificate after the change", ch.ref.Where))
		}
		report = append(report, ch.ref.Where+" updated"+note)
	}

	deleted, keep := 0, plugin.KeepOld(cfg)
	for i, n := range pruneOrder(before, prefix, name) {
		if i >= keep && c.json(ctx, http.MethodDelete, fwbCerts, url.Values{"mkey": {n}}, nil, nil) == nil {
			deleted++
		}
	}
	verb := "uploaded as"
	if existed {
		verb = "already on the device as"
	}
	return fmt.Sprintf("%s %s; %s; removed %d old certificate(s)", verb, name, strings.Join(report, ", "), deleted), nil
}
