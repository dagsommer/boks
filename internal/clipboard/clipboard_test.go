package clipboard

import (
	"bytes"
	"errors"
	"testing"
)

func TestCheckPNG(t *testing.T) {
	png := append(append([]byte{}, pngMagic...), "body"...)
	if got, err := checkPNG(png); err != nil || !bytes.Equal(got, png) {
		t.Fatalf("a PNG was refused: %v", err)
	}
	for name, data := range map[string][]byte{
		"empty": nil,
		"text":  []byte("a password"),
		"jpeg":  {0xff, 0xd8, 0xff, 0xe0},
	} {
		if _, err := checkPNG(data); !errors.Is(err, ErrNoImage) {
			t.Errorf("%s: err = %v, want ErrNoImage", name, err)
		}
	}
	big := append(append([]byte{}, pngMagic...), make([]byte, MaxImageBytes)...)
	if _, err := checkPNG(big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an oversize image: err = %v, want ErrTooLarge", err)
	}
}

func TestLimitedStopsGrowing(t *testing.T) {
	var l limited
	chunk := make([]byte, MaxImageBytes)
	for i := 0; i < 5; i++ {
		l.Write(chunk)
	}
	if !l.over {
		t.Error("a helper printing far more than any image was not noticed")
	}
	if l.buf.Len() > 3*MaxImageBytes {
		t.Errorf("the buffer grew to %d bytes", l.buf.Len())
	}
}
