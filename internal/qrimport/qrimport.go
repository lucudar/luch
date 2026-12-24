// Package qrimport extracts a QR payload locally without logging or interpreting it.
package qrimport

import (
	"bytes"
	"encoding/base64"
	"errors"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"
)

const maxBytes = 8 << 20

// Decode accepts a PNG, JPEG or GIF base64 data URL, at most 8 MiB decoded.
// All errors are static Russian strings and never include the image or QR payload.
func Decode(dataURL string) (string, error) {
	head, body, ok := strings.Cut(dataURL, ",")
	if !ok || (head != "data:image/png;base64" && head != "data:image/jpeg;base64" && head != "data:image/gif;base64") {
		return "", errors.New("Неподдерживаемый формат картинки")
	}
	if len(body) > base64.StdEncoding.EncodedLen(maxBytes) {
		return "", errors.New("Картинка слишком большая")
	}
	data, e := base64.StdEncoding.DecodeString(body)
	if e != nil {
		return "", errors.New("Неподдерживаемый формат картинки")
	}
	if len(data) > maxBytes {
		return "", errors.New("Картинка слишком большая")
	}
	cfg, format, e := image.DecodeConfig(bytes.NewReader(data))
	if e != nil || !strings.Contains(head, "image/"+format+";") {
		return "", errors.New("Неподдерживаемый формат картинки")
	}
	// A separate pixel limit prevents compressed image decompression bombs.
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width) > 40_000_000/int64(cfg.Height) {
		return "", errors.New("Картинка слишком большая")
	}
	img, _, e := image.Decode(bytes.NewReader(data))
	if e != nil {
		return "", errors.New("Неподдерживаемый формат картинки")
	}
	images := []image.Image{img}
	if cfg.Width > 1600 || cfg.Height > 1600 {
		images = append(images, scaled(img, 1600))
	}
	for _, im := range images {
		bitmap, e := gozxing.NewBinaryBitmapFromImage(im)
		if e != nil {
			continue
		}
		for _, invert := range []bool{false, true} {
			b := bitmap
			if invert {
				b, e = gozxing.NewBinaryBitmap(gozxing.NewHybridBinarizer(gozxing.NewLuminanceSourceFromImage(im).Invert()))
				if e != nil {
					continue
				}
			}
			result, e := qrcode.NewQRCodeReader().Decode(b, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true})
			if e == nil {
				return result.GetText(), nil
			}
		}
	}
	return "", errors.New("QR-код не найден")
}
func scaled(src image.Image, max int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w >= h {
		h = h * max / w
		w = max
	} else {
		w = w * max / h
		h = max
	}
	if w < 1 {
		w = 1
	}
	if h < 1 {
		h = 1
	}
	dst := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dst.SetGray(x, y, color.GrayModel.Convert(src.At(b.Min.X+x*b.Dx()/w, b.Min.Y+y*b.Dy()/h)).(color.Gray))
		}
	}
	return dst
}
