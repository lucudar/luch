//go:build windows

package main

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// WebView2 Runtime client id in EdgeUpdate (Microsoft's documented way to detect it).
const webview2Client = `Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`

// WebView2DownloadURL is Microsoft's Evergreen bootstrapper page.
const webView2DownloadURL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"

func webView2Installed() bool {
	for _, k := range []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\` + webview2Client},
		{registry.LOCAL_MACHINE, `SOFTWARE\` + webview2Client},
		{registry.CURRENT_USER, `Software\` + webview2Client},
	} {
		key, err := registry.OpenKey(k.root, k.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		pv, _, err := key.GetStringValue("pv")
		key.Close()
		if err == nil && pv != "" && strings.Trim(pv, "0.") != "" {
			return true
		}
	}
	return false
}

// ensureWebView2 shows a Russian system dialog instead of a crash when the runtime is
// missing, offers the download page, and tells main to exit.
func ensureWebView2() bool {
	if webView2Installed() {
		return true
	}
	text := "Для окна Luch нужен компонент Microsoft Edge WebView2 Runtime, а на этом компьютере его нет.\n\n" +
		"Он бесплатный, ставится за минуту и нужен многим программам. Скачать можно с сайта Microsoft:\n" +
		webView2DownloadURL + "\n\nОткрыть страницу загрузки сейчас?"
	t, _ := windows.UTF16PtrFromString(text)
	title, _ := windows.UTF16PtrFromString("Luch: нужен WebView2")
	const mbYesNo, mbIconWarning, idYes = 0x4, 0x30, 6
	r, _, _ := windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0,
		uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(title)), mbYesNo|mbIconWarning)
	if r == idYes {
		verb, _ := windows.UTF16PtrFromString("open")
		url, _ := windows.UTF16PtrFromString(webView2DownloadURL)
		_ = windows.ShellExecute(0, verb, url, nil, nil, windows.SW_SHOWNORMAL)
	}
	return false
}
