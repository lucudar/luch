//go:build windows

package linkreg

import (
	"errors"
	"golang.org/x/sys/windows/registry"
	"path/filepath"
	"strings"
)

const classes = `Software\Classes\`

func command(scheme string) string {
	if !validScheme(scheme) {
		return ""
	}
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.CLASSES_ROOT} {
		path := classes + scheme + `\shell\open\command`
		if root == registry.CLASSES_ROOT {
			path = scheme + `\shell\open\command`
		}
		k, e := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if e != nil {
			continue
		}
		v, _, _ := k.GetStringValue("")
		k.Close()
		return v
	}
	return ""
}

// Owner returns the registered executable only, never its arguments.
func Owner(scheme string) string {
	s := strings.TrimSpace(command(scheme))
	if strings.HasPrefix(s, `"`) {
		v, _, ok := strings.Cut(s[1:], `"`)
		if ok {
			return v
		}
		return ""
	}
	low := strings.ToLower(s)
	i := strings.Index(low, ".exe")
	if i >= 0 {
		return s[:i+4]
	}
	return ""
}
func same(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}
func validate(exe string, schemes []string) error {
	if !filepath.IsAbs(exe) || strings.ContainsAny(exe, "\"\x00\r\n%") {
		return errors.New("Неверный путь приложения")
	}
	for _, s := range schemes {
		if !validScheme(s) {
			return errors.New("Неверная схема ссылки")
		}
	}
	return nil
}
func write(path, name, value string) error {
	k, _, e := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

// Register never replaces a handler belonging to another executable.
func Register(exe string, schemes []string) (registered, skipped []string, err error) {
	if err = validate(exe, schemes); err != nil {
		return
	}
	for _, s := range schemes {
		// Existing empty/malformed keys are also foreign: do not claim them.
		k, e := registry.OpenKey(registry.CURRENT_USER, classes+s, registry.READ)
		if e == nil {
			k.Close()
			if !same(Owner(s), exe) {
				skipped = append(skipped, s)
				continue
			}
		} else if e != registry.ErrNotExist {
			err = e
			return
		} else {
			// HKCR merges per-machine and per-user handlers. An installed Happ
			// may own a scheme in HKLM even when no HKCU key exists.
			merged, me := registry.OpenKey(registry.CLASSES_ROOT, s, registry.READ)
			if me == nil {
				merged.Close()
				if !same(Owner(s), exe) {
					skipped = append(skipped, s)
					continue
				}
			} else if me != registry.ErrNotExist {
				err = me
				return
			}
		}
		vals := [][3]string{{classes + s, "", "URL:Ссылка приложения"}, {classes + s, "URL Protocol", ""}, {classes + s + `\DefaultIcon`, "", `"` + exe + `",0`}, {classes + s + `\shell\open\command`, "", `"` + exe + `" --open "%1"`}}
		for _, v := range vals {
			if err = write(v[0], v[1], v[2]); err != nil {
				return
			}
		}
		registered = append(registered, s)
	}
	return
}

// Unregister removes only registrations still owned by this executable.
func Unregister(exe string, schemes []string) error {
	if e := validate(exe, schemes); e != nil {
		return e
	}
	for _, s := range schemes {
		if same(Owner(s), exe) {
			if e := removeTree(classes + s); e != nil {
				return e
			}
		}
	}
	return nil
}
func removeTree(path string) error {
	k, e := registry.OpenKey(registry.CURRENT_USER, path, registry.READ|registry.WRITE)
	if e == registry.ErrNotExist {
		return nil
	}
	if e != nil {
		return e
	}
	children, e := k.ReadSubKeyNames(-1)
	k.Close()
	if e != nil {
		return e
	}
	for _, child := range children {
		if e = removeTree(path + `\` + child); e != nil {
			return e
		}
	}
	return registry.DeleteKey(registry.CURRENT_USER, path)
}
