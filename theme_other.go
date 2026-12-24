//go:build !windows

package main

import (
	"os"
	"strings"
)

func systemDark() bool { return strings.Contains(strings.ToLower(os.Getenv("GTK_THEME")), "dark") }
