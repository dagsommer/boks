// Package clipboard reads an image off the host's clipboard, for a sandbox that has been
// allowed to paste one.
//
// A terminal's paste is text, so Claude Code and Copilot CLI read the operating system's
// clipboard themselves when they are asked for an image, and a Linux guest has no clipboard to
// read. This is the host half of the bridge that gives it one; the guest half is the
// `wl-paste` and `xclip` shims and the Wayland socket in images/base, and the proxy endpoint
// between them is internal/proxy's clipboard.boks.internal.
//
// Only images, and only PNG: the host converts whatever the clipboard holds with the operating
// system's own facilities, and Boks never decodes the bytes. Text is never read, so a password
// that was copied is not reachable through this, whatever is asked of it.
package clipboard

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

// MaxImageBytes is the largest image that is passed on. A screenshot of a large display is a
// few megabytes; this is well above that and far below anything that would strain the proxy.
const MaxImageBytes = 20 << 20

// readTimeout bounds one run of a host helper (osascript, powershell, wl-paste): an agent is
// waiting on it, and a clipboard owner that never answers must not hold a guest forever.
const readTimeout = 8 * time.Second

// ErrNoImage means the clipboard holds no image: it is empty, or holds text or files.
var ErrNoImage = errors.New("the clipboard holds no image")

// ErrTooLarge means the clipboard holds an image over MaxImageBytes.
var ErrTooLarge = errors.New("the clipboard image is too large")

// Reader reads the host clipboard.
type Reader interface {
	// PNG returns the clipboard's image as PNG data, or ErrNoImage.
	PNG(ctx context.Context) ([]byte, error)
}

// New returns the Reader for this machine.
func New() Reader { return systemReader{} }

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// checkPNG is the one place an image is accepted: it must be a PNG, and not too large. It
// looks at the signature only; it does not decode.
func checkPNG(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrNoImage
	}
	if len(data) > MaxImageBytes {
		return nil, ErrTooLarge
	}
	if !bytes.HasPrefix(data, pngMagic) {
		return nil, ErrNoImage
	}
	return data, nil
}

// run executes a host helper with a deadline and returns its standard output, capped. A
// helper that fails (osascript when the clipboard has no such flavour exits non-zero) is
// reported as ErrNoImage by the callers that expect that.
func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out limited
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.over {
		return nil, ErrTooLarge
	}
	return out.buf.Bytes(), nil
}

// limited collects output up to a cap, and notes when it was exceeded rather than growing.
// The cap is on the encoded form a helper prints (hex or base64 is up to twice the size), so
// it is generous; checkPNG enforces the real limit on the decoded bytes.
type limited struct {
	buf  bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > 3*MaxImageBytes {
		l.over = true
		return len(p), nil
	}
	return l.buf.Write(p)
}
