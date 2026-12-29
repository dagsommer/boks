package clipboard

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestParseOsascriptData(t *testing.T) {
	want := append(append([]byte{}, pngMagic...), 1, 2, 3)
	out := []byte("«data PNGf" + hex.EncodeToString(want) + "»\n")
	got, err := parseOsascriptData(out, "PNGf")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %x, %v", got, err)
	}
	if _, err := parseOsascriptData(out, "TIFF"); !errors.Is(err, ErrNoImage) {
		t.Errorf("the wrong flavour: err = %v", err)
	}
	if _, err := parseOsascriptData([]byte("hello"), "PNGf"); !errors.Is(err, ErrNoImage) {
		t.Errorf("text: err = %v", err)
	}
}

// TestLiveClipboard puts a PNG on the real clipboard and reads it back. It replaces whatever
// is on the clipboard, so it runs only when asked: BOKS_CLIPBOARD_LIVE=1 go test ./internal/clipboard
func TestLiveClipboard(t *testing.T) {
	if os.Getenv("BOKS_CLIPBOARD_LIVE") != "1" {
		t.Skip("set BOKS_CLIPBOARD_LIVE=1 to run; it overwrites the clipboard")
	}
	// A 1x1 PNG.
	png, _ := hex.DecodeString("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360f8cfc0f01f0005000201a5f645c40000000049454e44ae426082")
	file := filepath.Join(t.TempDir(), "x.png")
	if err := os.WriteFile(file, png, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("osascript", "-e",
		`set the clipboard to (read (POSIX file "`+file+`") as «class PNGf»)`).CombinedOutput(); err != nil {
		t.Fatalf("setting the clipboard: %v %s", err, out)
	}
	got, err := New().PNG(context.Background())
	if err != nil {
		t.Fatalf("PNG: %v", err)
	}
	if !bytes.HasPrefix(got, pngMagic) {
		t.Fatalf("not a PNG: %x", got[:8])
	}

	// With only text on it, there is no image to hand over.
	exec.Command("osascript", "-e", `set the clipboard to "a password"`).Run()
	if _, err := New().PNG(context.Background()); !errors.Is(err, ErrNoImage) {
		t.Errorf("text on the clipboard: err = %v, want ErrNoImage", err)
	}
	exec.Command("osascript", "-e", `set the clipboard to ""`).Run()
}
