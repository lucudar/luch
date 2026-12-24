//go:build !windows

package main

import "github.com/wailsapp/wails/v3/pkg/services/notifications"

// newNotifier: none outside Windows (the Linux test bench has no desktop session bus).
func newNotifier() *notifications.NotificationService { return nil }
