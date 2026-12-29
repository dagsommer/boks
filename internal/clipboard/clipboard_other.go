//go:build !darwin && !windows

package clipboard

import (
	"context"
	"os/exec"
	"strings"
)

type systemReader struct{}

// PNG uses wl-paste on a Wayland session and xclip on an X11 one, whichever is installed. A
// Linux host with neither has no clipboard Boks can read, which is "no image".
func (systemReader) PNG(ctx context.Context) ([]byte, error) {
	if path, err := exec.LookPath("wl-paste"); err == nil {
		if types, err := run(ctx, path, "--list-types"); err == nil && hasType(types, "image/png") {
			if out, err := run(ctx, path, "--type", "image/png"); err == nil {
				return checkPNG(out)
			}
		}
	}
	if path, err := exec.LookPath("xclip"); err == nil {
		if types, err := run(ctx, path, "-selection", "clipboard", "-t", "TARGETS", "-o"); err == nil && hasType(types, "image/png") {
			if out, err := run(ctx, path, "-selection", "clipboard", "-t", "image/png", "-o"); err == nil {
				return checkPNG(out)
			}
		}
	}
	return nil, ErrNoImage
}

func hasType(list []byte, want string) bool {
	for _, line := range strings.Split(string(list), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
