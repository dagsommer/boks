// boks-wayland-clip is the smallest Wayland server that lets a clipboard reader find an image.
//
// Copilot CLI reads the clipboard through a native module that speaks the Wayland
// data-control protocol, and a sandbox has no compositor. This listens on a socket where a
// Wayland client looks for one and implements just enough of wl_seat and
// zwlr_data_control_manager_v1 for a client to ask "what is on the clipboard" and read it. The
// answer comes from the host through the Boks proxy (http://clipboard.boks.internal), which
// serves an image only when the sandbox was started with --clipboard-image; otherwise the
// clipboard here is simply empty.
//
// It is read-only. A client that sets a selection is accepted and ignored, so copying in the
// guest neither fails nor reaches the host.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// clipboardURL is where the host clipboard is served. The override exists so the server can be
// tried against a stand-in; nothing in an image sets it.
var clipboardURL = func() string {
	if v := os.Getenv("BOKS_CLIPBOARD_URL"); v != "" {
		return v
	}
	return "http://clipboard.boks.internal"
}()

// host is where the clipboard comes from; a test replaces it.
type host interface {
	types() []string
	image() ([]byte, error)
}

type proxyHost struct{ client *http.Client }

func (h proxyHost) get(path string) (*http.Response, error) { return h.client.Get(clipboardURL + path) }

func (h proxyHost) types() []string {
	resp, err := h.get("/types")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var out []string
	for _, l := range strings.Split(string(body), "\n") {
		if l = strings.TrimSpace(l); l == "image/png" {
			out = append(out, l)
		}
	}
	return out
}

func (h proxyHost) image() ([]byte, error) {
	resp, err := h.get("/image")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("host answered %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 21<<20))
}

func main() {
	path := os.Getenv("WAYLAND_DISPLAY")
	if !filepath.IsAbs(path) {
		if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" && path != "" {
			path = filepath.Join(dir, path)
		} else {
			path = "/tmp/boks-wayland/wayland-0"
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		log.Fatal(err)
	}
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		log.Fatal(err)
	}
	os.Chmod(path, 0o600)
	h := proxyHost{client: &http.Client{Timeout: 15 * time.Second}} // honours HTTP_PROXY
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c.(*net.UnixConn), h)
	}
}

// debugf logs when BOKS_CLIPBOARD_DEBUG is set, which names what a client asked for.
func debugf(format string, args ...any) {
	if os.Getenv("BOKS_CLIPBOARD_DEBUG") != "" {
		log.Printf(format, args...)
	}
}
