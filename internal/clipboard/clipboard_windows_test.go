package clipboard

import (
	"encoding/base64"
	"errors"
	"testing"
)

func TestDecodeBase64PNG(t *testing.T) {
	png := append(append([]byte{}, pngMagic...), 9)
	got, err := decodeBase64PNG([]byte(base64.StdEncoding.EncodeToString(png) + "\r\n"))
	if err != nil || string(got) != string(png) {
		t.Fatalf("got %x, %v", got, err)
	}
	if _, err := decodeBase64PNG([]byte("\r\n")); !errors.Is(err, ErrNoImage) {
		t.Errorf("empty output: err = %v", err)
	}
}
