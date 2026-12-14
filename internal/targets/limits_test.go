package targets

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
	"testing"
)

// The ssh package copies a command's output with io.Copy. The output limit must hold through it, not
// only through Write. Security audit 2026-12-14.
func TestCommandOutputLimitHoldsThroughIOCopy(t *testing.T) {
	var b limitedBuffer
	if _, err := io.Copy(&b, io.LimitReader(zeros{}, maxOutput+(1<<20))); err != nil {
		t.Fatal(err)
	}
	if b.Len() > maxOutput || !b.over {
		t.Errorf("kept %d bytes (limit %d), over=%v", b.Len(), maxOutput, b.over)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Files a container's find reports are kept to the folders that were searched, whatever their names.
func TestDiscoveredFilesStayInsideTheSearchedFolders(t *testing.T) {
	dirs := []string{"/var/lib/docker/volumes/app/_data", "/srv/certs/"}
	for p, want := range map[string]bool{
		"/var/lib/docker/volumes/app/_data/tls.crt": true,
		"/srv/certs/a b.pem":                        true,
		"/etc/ssl/private/host.key":                 false,
		"/srv/certs-other/x.pem":                    false,
	} {
		if underAny(p, dirs) != want {
			t.Errorf("%s: got %v", p, !want)
		}
	}
}

// A server that signs in and then never answers a session request must not hold the caller past its
// context: opening the session takes no context of its own. Security audit 2026-12-14.
func TestAStalledServerDoesNotHoldACommandPastItsDeadline(t *testing.T) {
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	// a real socket: an unbuffered pipe deadlocks the two version lines of the handshake
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		server, err := ln.Accept()
		if err != nil {
			return
		}
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		_, chans, reqs, err := ssh.NewServerConn(server, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for range chans { // never accepted or rejected: the client waits
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, chans, reqs, err := ssh.NewClientConn(client, "stalled", &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	h := &sshHost{addr: "stalled", client: ssh.NewClient(c, chans, reqs), sudo: "root"}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, err := h.exec(ctx, "true", false, nil); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a command on a stalled server succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the command was still waiting long after its deadline")
	}
}
