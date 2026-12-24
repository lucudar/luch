//go:build windows

package main

import "github.com/wailsapp/wails/v3/pkg/services/notifications"

// newNotifier: Windows toasts for "server switched" (Settings.Notify).
func newNotifier() *notifications.NotificationService { return notifications.New() }
