package clipboard

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
)

type systemReader struct{}

// PNG asks the pasteboard for its PNG flavour, and for its TIFF one when there is no PNG
// (some applications put only TIFF there) and has the system convert that with sips.
//
// osascript prints a clipboard flavour as «data PNGf<hex>». It exits non-zero when the
// clipboard has no such flavour, which is how "no image" shows up.
func (systemReader) PNG(ctx context.Context) ([]byte, error) {
	if out, err := run(ctx, "/usr/bin/osascript", "-e", "the clipboard as «class PNGf»"); err == nil {
		if data, derr := parseOsascriptData(out, "PNGf"); derr == nil {
			return checkPNG(data)
		}
	}
	out, err := run(ctx, "/usr/bin/osascript", "-e", "the clipboard as «class TIFF»")
	if err != nil {
		return nil, ErrNoImage
	}
	tiff, err := parseOsascriptData(out, "TIFF")
	if err != nil {
		return nil, ErrNoImage
	}
	return tiffToPNG(ctx, tiff)
}

var dataRE = regexp.MustCompile(`^\s*«data (\w{4})([0-9A-Fa-f]*)»\s*$`)

// parseOsascriptData decodes osascript's «data XXXX<hex>» rendering of a flavour.
func parseOsascriptData(out []byte, flavour string) ([]byte, error) {
	m := dataRE.FindSubmatch(out)
	if m == nil || string(m[1]) != flavour {
		return nil, ErrNoImage
	}
	return hex.DecodeString(string(m[2]))
}

// tiffToPNG converts with sips, the system's own image tool, through temporary files that
// are removed again.
func tiffToPNG(ctx context.Context, tiff []byte) ([]byte, error) {
	if len(tiff) == 0 || len(tiff) > 4*MaxImageBytes {
		return nil, ErrNoImage
	}
	dir, err := os.MkdirTemp("", "boks-clip-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	in, out := filepath.Join(dir, "in.tiff"), filepath.Join(dir, "out.png")
	if err := os.WriteFile(in, tiff, 0o600); err != nil {
		return nil, err
	}
	if _, err := run(ctx, "/usr/bin/sips", "-s", "format", "png", in, "--out", out); err != nil {
		return nil, ErrNoImage
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil, ErrNoImage
	}
	return checkPNG(data)
}
