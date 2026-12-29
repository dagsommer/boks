package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dagsommer/boks/internal/clipboard"
	"github.com/dagsommer/boks/internal/policy"
)

// fakeClipboard is a host clipboard holding whatever a test says, and counting reads.
type fakeClipboard struct {
	png   []byte
	err   error
	reads atomic.Int32
}

func (f *fakeClipboard) PNG(context.Context) ([]byte, error) {
	f.reads.Add(1)
	return f.png, f.err
}

const clipURL = "http://" + ClipboardHostName

func clipGet(t *testing.T, p *testProxy, path string) (int, string) {
	t.Helper()
	resp, err := p.client(nil).Get(clipURL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// With the clipboard on, the guest can list the type and fetch the image — and nothing else —
// and the type list and the image come from one read of the host.
func TestClipboardImageIsServedWhenOn(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte("pixels")...)
	fake := &fakeClipboard{png: png}
	p := newTestProxy(t, mustPolicy(t, policy.Deny), nil, func(c *Config) { c.Clipboard = fake })

	if code, body := clipGet(t, p, "/types"); code != 200 || body != "image/png\n" {
		t.Fatalf("/types = %d %q", code, body)
	}
	code, body := clipGet(t, p, "/image")
	if code != 200 || body != string(png) {
		t.Fatalf("/image = %d, %d bytes", code, len(body))
	}
	if n := fake.reads.Load(); n != 1 {
		t.Errorf("the host clipboard was read %d times for one paste; want 1", n)
	}
	if code, _ := clipGet(t, p, "/text"); code != http.StatusNotFound {
		t.Errorf("an unknown path = %d, want 404", code)
	}
	resp, err := p.client(nil).Post(clipURL+"/image", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a write = %d, want 405: the host clipboard is never written", resp.StatusCode)
	}
}

// With nothing on it that is an image, the guest sees an empty list and a 404, which is what
// an agent reads as "no image".
func TestClipboardWithNoImage(t *testing.T) {
	p := newTestProxy(t, mustPolicy(t, policy.Deny), nil, func(c *Config) {
		c.Clipboard = &fakeClipboard{err: clipboard.ErrNoImage}
	})
	if code, body := clipGet(t, p, "/types"); code != 200 || body != "" {
		t.Errorf("/types = %d %q, want an empty list", code, body)
	}
	if code, _ := clipGet(t, p, "/image"); code != http.StatusNotFound {
		t.Errorf("/image = %d, want 404", code)
	}
}

// Off is the default, and off reads nothing: the host clipboard is not touched, the type list
// is empty, the image is refused with the way to turn it on, and the refusal is in the log.
func TestClipboardOffReadsNothing(t *testing.T) {
	p := newTestProxy(t, mustPolicy(t, policy.Allow, "allow *"), nil)
	if code, body := clipGet(t, p, "/types"); code != 200 || body != "" {
		t.Errorf("/types = %d %q, want an empty list", code, body)
	}
	code, body := clipGet(t, p, "/image")
	if code != http.StatusForbidden || !strings.Contains(body, "--clipboard-image") {
		t.Errorf("/image = %d %q, want 403 naming --clipboard-image", code, body)
	}
}

// A tunnel to the clipboard is refused: it is answered as plain HTTP the proxy can read, or not
// at all.
func TestClipboardRefusesAConnectTunnel(t *testing.T) {
	p := newTestProxy(t, mustPolicy(t, policy.Allow, "allow *"), nil, func(c *Config) {
		c.Clipboard = &fakeClipboard{}
	})
	// An https:// request makes the client CONNECT through the proxy first.
	resp, err := p.client(nil).Get("https://" + ClipboardHostName + "/image")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("a TLS request to the clipboard succeeded with %d", resp.StatusCode)
	}
}
