// Command luch is the desktop client: a Wails v3 window over internal/app.
//
// The same executable also runs as the elevated copy started by "restart as administrator"
// (--elevated-from), by the "always run as administrator" task (--from-task) and as the
// one-shot that creates those tasks (--task-sync), see launch.go and internal/elevate.
package main

import (
	"context"
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"

	"luch/internal/app"
	"luch/internal/brand"
	"luch/internal/elevate"
	"luch/internal/linkreg"
	"luch/internal/model"
	"luch/internal/store"
	"luch/internal/sysproxy"
	"luch/internal/tun"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var trayIcon []byte

func init() {
	application.RegisterEvent[model.Status](app.EventStatus)
	application.RegisterEvent[model.Probe](app.EventProbe)
	application.RegisterEvent[[]model.Subscription](app.EventSubscriptions)
	application.RegisterEvent[string](app.EventLog)
	application.RegisterEvent[model.ImportRequest](app.EventImportRequest)
}

// linkSchemes are registered for "open links from the browser". A scheme another program
// already owns (an installed Happ keeps happ://) is skipped.
var linkSchemes = []string{"luch", "happ", "incy"}

func main() {
	l := parseArgs(os.Args[1:])
	if l.taskSync {
		os.Exit(runTaskSync(l))
	}
	sid, err := elevate.UserSID()
	if err != nil {
		log.Fatal(err)
	}
	if l.restoreProxy {
		os.Exit(restoreProxy(sid))
	}
	if l.elevatedFrom != 0 {
		// Elevated copy from RestartAsAdmin: same account, or the keys in data/ are unreadable.
		if !elevate.IsAdmin() {
			os.Exit(elevate.CodeNotAdmin)
		}
		if l.userSID != sid {
			os.Exit(elevate.CodeOtherUser)
		}
	}
	dataDir := store.DataDir()
	if d := os.Getenv("LUCH_DATA_DIR"); d != "" {
		dataDir = d
	}
	var inst *elevate.Instance
	if l.elevatedFrom != 0 {
		if st, err := store.Open(dataDir); err != nil || st.CheckReadable() != nil {
			os.Exit(elevate.CodeNoData)
		}
		// Tell the old copy we can take over; it restores the system proxy and exits.
		if _, err := elevate.Notify(sid, elevate.Message{Op: "handoff", PID: os.Getpid()}, 10*time.Second); err != nil {
			log.Printf("старая копия не ответила: %v", err)
		}
		elevate.WaitPID(l.elevatedFrom, 30*time.Second)
		var ok bool
		inst, ok, err = elevate.AcquireWait(sid, 15*time.Second)
		if err != nil || !ok {
			os.Exit(elevate.CodeFailed)
		}
	} else {
		var ok bool
		inst, ok, err = elevate.Acquire(sid)
		if err == nil && !ok {
			// Another copy runs (maybe elevated): show it, pass the link, exit.
			msg := elevate.Message{Op: "show"}
			if l.open != "" {
				msg = elevate.Message{Op: "open", Link: l.open}
			}
			if _, err := elevate.Notify(sid, msg, 5*time.Second); err != nil {
				log.Printf("работающая копия не ответила: %v", err)
			}
			return
		}
		if err != nil {
			log.Printf("проверка второй копии: %v", err)
		}
		if startViaTask(l, sid) {
			inst.Release()
			return
		}
	}
	defer inst.Release()
	if !ensureWebView2() {
		os.Exit(1)
	}

	var (
		wapp       *application.App
		win        *application.WebviewWindow
		svc        *app.App
		tray       *application.SystemTray
		notifier   = newNotifier()
		handoff    = make(chan int, 1)
		trayMu     sync.Mutex
		lastStatus model.Status
	)
	show := func() {
		if win != nil {
			win.Show()
			win.Focus()
		}
	}
	rebuildTray := func() {}
	emit := func(ev string, data any) {
		if wapp == nil {
			return
		}
		wapp.Event.Emit(ev, data)
		switch ev {
		case app.EventSubscriptions:
			go rebuildTray()
		case app.EventStatus:
			s, _ := data.(model.Status)
			trayMu.Lock()
			prev := lastStatus
			lastStatus = s
			trayMu.Unlock()
			if tray != nil && (s.State != prev.State || s.ServerID != prev.ServerID) {
				tray.SetTooltip(trayTooltip(svc, s))
			}
			if s.State == model.StateOn && prev.State == model.StateSwitching && s.ServerID != "" && svc != nil && svc.GetSettings().Notify {
				name := serverName(svc, s.ServerID)
				if notifier == nil {
					return
				}
				if err := notifier.SendNotification(notifications.NotificationOptions{ID: fmt.Sprintf("switch-%d", time.Now().UnixNano()), Title: brand.Name, Body: "Сервер замер, переключился на " + name}); err != nil {
					log.Printf("уведомление: %v", err)
				}
			}
		}
	}
	quit := func() {
		if svc != nil {
			app.Shutdown(svc)
		}
		inst.Release()
		if wapp != nil {
			wapp.Quit()
		}
	}
	opts := app.Options{
		DataDir:  dataDir,
		Deps:     app.RealDeps(),
		Emit:     emit,
		Relaunch: relauncher(sid, handoff, quit),
		ApplySettings: func(old, s model.Settings) error {
			if old.RunAsAdmin != s.RunAsAdmin || (s.RunAsAdmin && old.AutoStart != s.AutoStart) {
				if err := applyTasks(dataDir, s.RunAsAdmin, s.AutoStart); err != nil {
					return err
				}
			}
			if old.HandleLinks != s.HandleLinks {
				exe, err := elevate.Executable()
				if err != nil {
					return err
				}
				if s.HandleLinks {
					reg, skipped, err := linkreg.Register(exe, linkSchemes)
					if err != nil {
						return err
					}
					log.Printf("ссылки из браузера: %v, заняты другой программой: %v", reg, skipped)
				} else if err := linkreg.Unregister(exe, linkSchemes); err != nil {
					return err
				}
			}
			return nil
		},
		OnSettings: func(old, s model.Settings) {
			go rebuildTray()
			if wapp == nil {
				return
			}
			// Autostart: the logon task when running as administrator, else the Run key.
			wantRun := s.AutoStart && !s.RunAsAdmin
			hadRun := old.AutoStart && !old.RunAsAdmin
			if wantRun == hadRun {
				return
			}
			var err error
			if wantRun {
				err = wapp.Autostart.EnableWithOptions(application.AutostartOptions{Identifier: brand.Name, Arguments: []string{"--minimized"}})
			} else {
				err = wapp.Autostart.Disable()
			}
			if err != nil {
				log.Printf("автозапуск: %v", err)
			}
		},
	}
	devOverrides(&opts)
	svc, err = app.New(opts)
	if err != nil {
		log.Fatal(err)
	}
	inst.Serve(func(m elevate.Message) elevate.Reply {
		switch m.Op {
		case "show":
			show()
		case "open":
			show()
			if err := svc.RequestImport(m.Link); err != nil {
				return elevate.Reply{Error: err.Error()}
			}
		case "handoff":
			select {
			case handoff <- m.PID:
			default:
			}
		default:
			return elevate.Reply{Error: "неизвестная команда"}
		}
		return elevate.Reply{OK: true}
	})
	if err := app.Startup(svc); err != nil {
		log.Printf("запуск: %v", err)
	}
	if elevate.IsAdmin() {
		go func() { _ = elevate.DeleteTask(elevate.TaskOldHelper) }() // 0.2.0 helper, no longer used
	}
	settings := svc.GetSettings()
	bg := windowBackground(settings.Theme)

	services := []application.Service{application.NewService(svc)}
	if notifier != nil {
		services = append(services, application.NewService(notifier))
	}
	wapp = application.New(application.Options{
		Name:        brand.Name,
		Description: "Клиент VPN-подписок",
		Services:    services,
		Assets:      application.AssetOptions{Handler: application.AssetFileServerFS(assets)},
		Windows: application.WindowsOptions{
			WebviewUserDataPath:           filepath.Join(dataDir, "webview"),
			DisableQuitOnLastWindowClosed: true,
		},
		OnShutdown: func() { app.Shutdown(svc) },
	})

	win = wapp.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            brand.Name,
		Width:            960,
		Height:           640,
		MinWidth:         880,
		MinHeight:        600,
		Hidden:           l.minimized,
		BackgroundColour: application.NewRGB(bg[0], bg[1], bg[2]),
		URL:              "/",
	})
	// Closing the window keeps the VPN running in the tray; "Выход" in the tray quits.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		win.Hide()
	})

	tray = wapp.SystemTray.New()
	tray.SetIcon(trayIcon)
	tray.SetTooltip(brand.Name)
	rebuildTray = func() {
		trayMu.Lock()
		defer trayMu.Unlock()
		tray.SetMenu(trayMenu(svc, show, func() { wapp.Quit() }))
	}
	rebuildTray()
	tray.OnClick(show)

	if l.open != "" {
		go func() {
			time.Sleep(time.Second) // let the window subscribe to events
			if err := svc.RequestImport(l.open); err != nil {
				log.Printf("ссылка: %v", err)
			}
		}()
	}
	if l.connect != "" {
		go func() {
			if err := svc.Connect(connectTarget(l.connect)); err != nil {
				log.Printf("подключение после перезапуска: %v", err)
			}
		}()
	}
	if err := wapp.Run(); err != nil {
		log.Fatal(err)
	}
}

// restoreProxy runs once at logon after a crash with the system proxy on (RunOnce): puts the
// old proxy settings back unless a Luch is already running (it handles that itself).
func restoreProxy(sid string) int {
	inst, ok, err := elevate.Acquire(sid)
	if err != nil || !ok {
		return 0
	}
	defer inst.Release()
	dataDir := store.DataDir()
	if d := os.Getenv("LUCH_DATA_DIR"); d != "" {
		dataDir = d
	}
	if err := sysproxy.New(dataDir).Recover(); err != nil {
		return 1
	}
	return 0
}

func serverName(svc *app.App, id string) string {
	for _, s := range svc.ListServers("") {
		if s.ID == id {
			if s.Name != "" {
				return s.Name
			}
			break
		}
	}
	return "другой сервер"
}

func trayTooltip(svc *app.App, s model.Status) string {
	switch s.State {
	case model.StateOn:
		return brand.Name + ": подключено, " + serverName(svc, s.ServerID)
	case model.StateConnecting, model.StateSwitching:
		return brand.Name + ": подключаюсь"
	case model.StateError:
		return brand.Name + ": ошибка"
	}
	return brand.Name + ": отключено"
}

// trayMenu: open, connect (auto or a favourite server), disconnect, quit.
func trayMenu(svc *app.App, show func(), quit func()) *application.Menu {
	menu := application.NewMenu()
	menu.Add("Открыть").OnClick(func(*application.Context) { show() })
	menu.AddSeparator()
	menu.Add("Подключить (авто)").OnClick(func(*application.Context) { go trayConnect(svc, "", show) })
	fav := map[string]bool{}
	for _, id := range svc.GetSettings().Favorites {
		fav[id] = true
	}
	n := 0
	for _, s := range svc.ListServers("") {
		if !fav[s.ID] || s.Unsupported != "" || n >= 15 {
			continue
		}
		n++
		id := s.ID
		label := s.Name
		if r := []rune(label); len(r) > 48 {
			label = string(r[:47]) + "…"
		}
		if s.Country != "" {
			label = strings.ToUpper(s.Country) + "  " + label
		}
		menu.Add("★ " + label).OnClick(func(*application.Context) { go trayConnect(svc, id, show) })
	}
	menu.Add("Отключить").OnClick(func(*application.Context) { go svc.Disconnect() })
	menu.AddSeparator()
	menu.Add("Выход").OnClick(func(*application.Context) { quit() })
	return menu
}

func trayConnect(svc *app.App, id string, show func()) {
	if err := svc.Connect(id); err != nil {
		log.Printf("подключение из трея: %v", err)
	}
	if svc.GetStatus().NeedAdmin {
		show() // the question about administrator rights is in the window
	}
}

// devOverrides are test-lab knobs (local probe target, fast monitor). Nothing sets them in
// normal use.
func devOverrides(o *app.Options) {
	if u, ok := os.LookupEnv("LUCH_PROBE_URL"); ok {
		o.Probe.URL = u
		o.Probe.Fallbacks = nil
		if fb := os.Getenv("LUCH_PROBE_FALLBACKS"); fb != "" {
			o.Probe.Fallbacks = strings.Split(fb, ",")
		}
		o.Probe.StallTimeout = 2 * time.Second
		o.Probe.Timeout = 10 * time.Second
	}
	o.OpenLocalProxy = os.Getenv("LUCH_LOCAL_PROXY_NOAUTH") == "1"
	o.UIReadyFile = os.Getenv("LUCH_UI_READY_FILE")
	if os.Getenv("LUCH_LAB_NOT_ADMIN") == "1" {
		// Linux lab runs as root: behave like a normal Windows user for the TUN question.
		o.IsAdmin = func() bool { return false }
		o.OpenElevated = func(context.Context, tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedAdmin }
	}
	for env, dst := range map[string]*time.Duration{"LUCH_MONITOR": &o.Monitor, "LUCH_MONITOR_ACTIVE": &o.MonitorActive, "LUCH_MONITOR_TICK": &o.MonitorTick} {
		if d, err := time.ParseDuration(os.Getenv(env)); err == nil {
			*dst = d
		}
	}
}
