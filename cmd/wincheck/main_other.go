//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("wincheck runs on Windows only")
	os.Exit(2)
}
