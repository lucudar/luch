package main

// Window background before the page paints: the same colour as the page (--bg in
// frontend/src/app.css), so there is no dark flash in the light theme and no light flash
// in the dark one.
var (
	bgLight = [3]uint8{0xf4, 0xf5, 0xf7}
	bgDark  = [3]uint8{0x0c, 0x0d, 0x10}
)

func windowBackground(theme string) [3]uint8 {
	switch theme {
	case "dark":
		return bgDark
	case "light":
		return bgLight
	}
	if systemDark() {
		return bgDark
	}
	return bgLight
}
