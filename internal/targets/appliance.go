package targets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// Shared by the appliances whose certificate is uploaded under a new name and then pointed at: FortiADC
// (certificate group members) and FortiWeb (server policies and SNI entries).

// deviceRow is one place on a device that uses a certificate, as the tick list shows it (the same shape as a
// Linux server's rows, so the dialog has one panel for both).
type deviceRow struct {
	Group   string   `json:"group"`
	Where   string   `json:"where"`
	Name    string   `json:"name,omitempty"`
	Files   []string `json:"files"` // the certificate it uses now
	Subject string   `json:"subject,omitempty"`
	Expires string   `json:"expires,omitempty"`
	Why     string   `json:"why,omitempty"`
	Value   *devRef  `json:"value,omitempty"`
	Rules   []string `json:"rules"`
}

type deviceFound struct {
	System string      `json:"system"`
	Rows   []deviceRow `json:"rows"`
	Notes  []string    `json:"notes"`
}

// devRef is a ticked place, as stored with the target. Everything in it is checked against the device again
// before it is used.
type devRef struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`             // fortiadc: "member"; fortiweb: "policy" | "sni"
	Parent string `json:"parent"`           // group, policy or SNI group name
	Member string `json:"member,omitempty"` // the member's id inside its parent
	Where  string `json:"where"`
}

func chosenRefs(cfg map[string]string) ([]devRef, error) {
	var out []devRef
	if s := strings.TrimSpace(cfg["bindings"]); s != "" {
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, errors.New("the chosen places cannot be read: look at the device again and tick them")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("nothing is ticked: press Find certificates and tick where this certificate goes")
	}
	for _, r := range out {
		if r.Parent == "" || len(r.Parent) > 200 || len(r.Member) > 200 || strings.ContainsAny(r.Parent+r.Member, "\x00\r\n") {
			return nil, fmt.Errorf("%s cannot be used: look at the device again", r.Where)
		}
	}
	return out, nil
}

// pruneOrder lists CertSmith's older certificates, newest first, leaving out the one just installed.
func pruneOrder(names []string, prefix, current string) []string {
	var old []string
	for _, n := range names {
		if n != current && strings.HasPrefix(n, prefix+"-") {
			old = append(old, n)
		}
	}
	sort.Slice(old, func(i, j int) bool {
		ki, kj := fgNameOrder(old[i]), fgNameOrder(old[j])
		if ki != kj {
			return ki > kj
		}
		return old[i] > old[j]
	})
	return old
}

func randomPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// multipartBody builds a form with fields and files; it is rebuilt for every attempt.
type formFile struct {
	field, name string
	data        []byte
}

func multipartBody(fields map[string]string, files []formFile) (io.Reader, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := w.WriteField(k, fields[k]); err != nil {
			return nil, "", err
		}
	}
	for _, f := range files {
		p, err := w.CreateFormFile(f.field, f.name)
		if err != nil {
			return nil, "", err
		}
		if _, err := p.Write(f.data); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return &buf, w.FormDataContentType(), nil
}

// jsonClient is the HTTP plumbing both appliances share: one base address, one way of signing requests,
// and the device's own word on failure kept in the call log.
type jsonClient struct {
	base string
	hc   *http.Client
	sign func(*http.Request)
	// failed reads a 2xx answer and says whether the device reports a failure inside it
	failed func(raw []byte) (string, bool)
}

func (c *jsonClient) do(ctx context.Context, method, path string, q url.Values, body io.Reader, ctype string, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json")
	if c.sign != nil {
		c.sign(req)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	short := strings.TrimSpace(string(raw))
	if len(short) > 300 {
		short = short[:300]
	}
	if resp.StatusCode/100 != 2 {
		plugin.Annotate(ctx, short, true)
		msg := short
		if c.failed != nil {
			if m, bad := c.failed(raw); bad && m != "" {
				msg = m
			}
		}
		return &apiError{Status: resp.StatusCode, Msg: msg}
	}
	if c.failed != nil {
		if msg, bad := c.failed(raw); bad {
			plugin.Annotate(ctx, short, true)
			return &apiError{Status: resp.StatusCode, Msg: msg}
		}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("the device answered with something that is not JSON: %s", short)
		}
	}
	return nil
}

func (c *jsonClient) json(ctx context.Context, method, path string, q url.Values, body, out any) error {
	var rdr io.Reader
	ctype := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr, ctype = bytes.NewReader(b), "application/json"
	}
	return retryNet(ctx, 4, 3*time.Second, func() error {
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		return c.do(ctx, method, path, q, rdr, ctype, out)
	})
}

func (c *jsonClient) upload(ctx context.Context, path string, q url.Values, fields map[string]string, files []formFile, out any) error {
	return retryNet(ctx, 3, 3*time.Second, func() error {
		body, ctype, err := multipartBody(fields, files)
		if err != nil {
			return err
		}
		return c.do(ctx, http.MethodPost, path, q, body, ctype, out)
	})
}

// str reads a field that a device may send as a string or a number.
func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return fmt.Sprintf("%v", v)
		}
	}
	return ""
}
