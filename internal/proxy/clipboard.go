package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dagsommer/boks/internal/clipboard"
	"github.com/dagsommer/boks/internal/policy"
)

// ClipboardHostName is the name a sandbox uses to ask for the host's clipboard image:
// http://clipboard.boks.internal/types and /image, through the proxy.
//
// It is answered here and never resolved or dialled, the way HostName is, and for the same
// reason: the guest's only channel to the host is this proxy, so a service the host offers it
// has to be one the proxy answers, where it can be switched off and recorded.
//
// # What it is for, and what it costs
//
// Claude Code and Copilot CLI read an image off the OS clipboard when the user presses paste,
// and a Linux guest has no clipboard. The guest has `wl-paste` and `xclip` shims and a small
// Wayland socket (images/base) which ask this endpoint instead. Switched on with
// --clipboard-image, which is off unless asked for, this lets any process in the sandbox read
// the image that is on the host's clipboard *at that moment* — the same trade sbx makes with
// clipboard.imagePaste, and the reason it is opt-in. It serves one thing: a PNG, converted by the
// host's own tools and never decoded here. It reads no text, and nothing in the guest can write
// to the host clipboard through it. Every read is recorded with a byte count and never the
// content.
const ClipboardHostName = "clipboard.boks.internal"

// clipboardCacheTTL is how long a read is reused. The guest asks for the type list and then for
// the image, and a clipboard read can mean starting a helper process, so the pair is served from
// one read; short enough that a newly copied image is seen on the next paste.
const clipboardCacheTTL = 1500 * time.Millisecond

func isClipboard(t policy.Target) bool {
	return !t.IsIP() && strings.EqualFold(strings.TrimSuffix(t.Host, "."), ClipboardHostName)
}

type clipboardCache struct {
	mu   sync.Mutex
	at   time.Time
	data []byte
	err  error
}

// read returns the clipboard image, reusing a read made within clipboardCacheTTL.
func (s *Server) readClipboard(r *http.Request) ([]byte, error) {
	c := &s.clip
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < clipboardCacheTTL {
		return c.data, c.err
	}
	data, err := s.cfg.Clipboard.PNG(r.Context())
	c.at, c.data, c.err = time.Now(), data, err
	return data, err
}

// handleClipboard answers a plain-HTTP request for the clipboard.
func (s *Server) handleClipboard(w http.ResponseWriter, r *http.Request, target policy.Target) {
	if r.Method != http.MethodGet {
		http.Error(w, "boks: the clipboard can be read, never written\n", http.StatusMethodNotAllowed)
		return
	}
	path := r.URL.Path
	if path != "/types" && path != "/image" {
		http.Error(w, "boks: unknown clipboard request; use /types or /image\n", http.StatusNotFound)
		return
	}
	if s.cfg.Clipboard == nil {
		s.cfg.Engine.NoteRefused(policy.StageHTTP, target, policy.ModeForward,
			"clipboard images are off for this sandbox; start it with --clipboard-image")
		if path == "/types" {
			// An empty list is "no image", which is what a clipboard with nothing on it says.
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Boks-Policy", "deny")
			return
		}
		http.Error(w, "boks: clipboard images are off for this sandbox; start it with --clipboard-image\n", http.StatusForbidden)
		return
	}

	data, err := s.readClipboard(r)
	switch {
	case errors.Is(err, clipboard.ErrNoImage):
		s.cfg.Engine.Note(policy.StageHTTP, target, policy.ModeForward, "clipboard asked for; it holds no image")
		if path == "/types" {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Boks-Policy", "allow")
			return
		}
		http.Error(w, "boks: the host clipboard holds no image\n", http.StatusNotFound)
	case err != nil:
		reason := "the host clipboard could not be read: " + err.Error()
		s.cfg.Engine.NoteRefused(policy.StageHTTP, target, policy.ModeForward, reason)
		http.Error(w, "boks: "+reason+"\n", http.StatusBadGateway)
	case path == "/types":
		s.cfg.Engine.Note(policy.StageHTTP, target, policy.ModeForward, "clipboard image type listed")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Boks-Policy", "allow")
		fmt.Fprintln(w, "image/png")
	default:
		s.cfg.Engine.Note(policy.StageHTTP, target, policy.ModeForward,
			"clipboard image read: "+strconv.Itoa(len(data))+" bytes")
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Boks-Policy", "allow")
		w.Write(data)
	}
}
