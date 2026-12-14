package notify

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A failed delivery names the host, never the webhook URL, which often holds its token. Security audit 2026-12-14.
func TestAFailedWebhookDoesNotShowItsURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	err = sendWebhook(context.Background(), "http://"+addr+"/services/T000/B000/SECRET-TOKEN", Message{Subject: "s", Body: "b"})
	if err == nil {
		t.Fatal("delivery to a closed port succeeded")
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") || !strings.Contains(err.Error(), addr) {
		t.Errorf("error: %v", err)
	}
}

// Device text cannot become a Slack link or mention in the "text" field.
func TestWebhookTextIsEscapedForSlack(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	if err := sendWebhook(context.Background(), srv.URL, Message{Subject: "alert", Body: "device said <!channel> & <https://evil.example|click>"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got["text"], "<!channel>") || !strings.Contains(got["text"], "&lt;!channel&gt; &amp;") {
		t.Errorf("text: %q", got["text"])
	}
	if !strings.Contains(got["body"], "<!channel>") {
		t.Errorf("the plain body should be left as it was: %q", got["body"])
	}
}
