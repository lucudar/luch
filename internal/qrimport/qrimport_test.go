package qrimport

import (
	"bytes"
	"encoding/base64"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func makeQR(t *testing.T, text string) image.Image {
	t.Helper()
	m, e := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 360, 360, nil)
	if e != nil {
		t.Fatal(e)
	}
	im := image.NewGray(image.Rect(0, 0, m.GetWidth(), m.GetHeight()))
	for y := 0; y < m.GetHeight(); y++ {
		for x := 0; x < m.GetWidth(); x++ {
			v := uint8(255)
			if m.Get(x, y) {
				v = 0
			}
			im.SetGray(x, y, color.Gray{Y: v})
		}
	}
	return im
}
func TestDecode(t *testing.T) {
	for _, text := range []string{"vless://00000000-0000-4000-8000-000000000001@localhost:443?security=tls#local", "https://example.com/subscription/local-test"} {
		for _, variant := range []string{"plain", "screenshot", "huge", "inverted", "jpeg", "gif"} {
			t.Run(variant+text[:5], func(t *testing.T) {
				var im image.Image = makeQR(t, text)
				switch variant {
				case "screenshot", "huge":
					w, h := 1100, 850
					off := image.Pt(350, 250)
					if variant == "huge" {
						w, h = 2200, 1800
						off = image.Pt(800, 700)
					}
					bg := image.NewGray(image.Rect(0, 0, w, h))
					for y := 0; y < h; y++ {
						for x := 0; x < w; x++ {
							bg.SetGray(x, y, color.Gray{Y: uint8(190 + (x*17+y*31)%60)})
						}
					}
					draw.Draw(bg, image.Rectangle{Min: off, Max: off.Add(im.Bounds().Size())}, im, image.Point{}, draw.Src)
					im = bg
				case "inverted":
					bg := image.NewGray(im.Bounds())
					for y := 0; y < im.Bounds().Dy(); y++ {
						for x := 0; x < im.Bounds().Dx(); x++ {
							v := color.GrayModel.Convert(im.At(x, y)).(color.Gray)
							bg.SetGray(x, y, color.Gray{Y: 255 - v.Y})
						}
					}
					im = bg
				}
				var buf bytes.Buffer
				mime := "png"
				switch variant {
				case "jpeg":
					mime = "jpeg"
					_ = jpeg.Encode(&buf, im, &jpeg.Options{Quality: 85})
				case "gif":
					mime = "gif"
					_ = gif.Encode(&buf, im, nil)
				default:
					_ = png.Encode(&buf, im)
				}
				got, e := Decode("data:image/" + mime + ";base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))
				if e != nil || got != text {
					t.Fatalf("%s %v", got, e)
				}
			})
		}
	}
}
func TestErrors(t *testing.T) {
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewGray(image.Rect(0, 0, 64, 64)))
	for _, tt := range []struct{ input, want string }{
		{"data:text/plain;base64,AAAA", "Неподдерживаемый формат картинки"},
		{"data:image/png;base64,???", "Неподдерживаемый формат картинки"},
		{"data:image/png;base64," + strings.Repeat("A", base64.StdEncoding.EncodedLen(maxBytes)+1), "Картинка слишком большая"},
		{"data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes()), "QR-код не найден"},
		{"data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(b.Bytes()), "Неподдерживаемый формат картинки"},
	} {
		_, e := Decode(tt.input)
		if e == nil || e.Error() != tt.want {
			t.Fatalf("got %v want %s", e, tt.want)
		}
	}
}
