package clipboard

import (
	"context"
	"encoding/base64"
	"strings"
)

type systemReader struct{}

// script prints the clipboard image as base64 PNG, and nothing when there is none. STA is
// required by the clipboard API.
const script = `Add-Type -AssemblyName System.Windows.Forms,System.Drawing;` +
	`$i=[System.Windows.Forms.Clipboard]::GetImage();` +
	`if($i){$m=New-Object System.IO.MemoryStream;` +
	`$i.Save($m,[System.Drawing.Imaging.ImageFormat]::Png);` +
	`[Convert]::ToBase64String($m.ToArray())}`

func (systemReader) PNG(ctx context.Context) ([]byte, error) {
	out, err := run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", script)
	if err != nil {
		return nil, ErrNoImage
	}
	return decodeBase64PNG(out)
}

func decodeBase64PNG(out []byte) ([]byte, error) {
	text := strings.TrimSpace(string(out))
	if text == "" {
		return nil, ErrNoImage
	}
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, ErrNoImage
	}
	return checkPNG(data)
}
