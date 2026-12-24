package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"luch/internal/elevate"
	"luch/internal/model"
)

// launchArgs is the command line of Luch.exe.
//
//	--minimized                 start in the tray (autostart)
//	--from-task                 started by the \Luch\App or \Luch\Autostart task (elevated)
//	--elevated-from PID         elevated copy started by RestartAsAdmin of process PID
//	--user-sid SID              the account the old copy runs as (checked by the new one)
//	--connect ID|auto           connect right after start
//	--open LINK                 a link from the browser (subscription, server, profile)
//	--restore-proxy             once at logon after a crash: put the old system proxy back
//	--task-sync --admin 0|1 --autostart 0|1 --result FILE
//	                            elevated one-shot: create or remove the scheduled tasks
type launchArgs struct {
	minimized, fromTask, taskSync bool
	restoreProxy                  bool
	elevatedFrom                  int
	userSID, connect, open        string
	admin, autostart              bool
	result                        string
}

func parseArgs(args []string) launchArgs {
	var l launchArgs
	next := func(i *int) string {
		if *i+1 < len(args) {
			*i++
			return args[*i]
		}
		return ""
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--minimized":
			l.minimized = true
		case "--from-task":
			l.fromTask = true
		case "--task-sync":
			l.taskSync = true
		case "--restore-proxy":
			l.restoreProxy = true
		case "--elevated-from":
			l.elevatedFrom, _ = strconv.Atoi(next(&i))
		case "--user-sid":
			l.userSID = next(&i)
		case "--connect":
			l.connect = next(&i)
		case "--open":
			l.open = next(&i)
		case "--admin":
			l.admin = next(&i) == "1"
		case "--autostart":
			l.autostart = next(&i) == "1"
		case "--result":
			l.result = next(&i)
		default:
			// A browser may pass the link alone ("%1" without --open).
			if l.open == "" && strings.Contains(args[i], "://") {
				l.open = args[i]
			}
		}
	}
	return l
}

func b01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// taskSpecs are the tasks for "always run as administrator" (and autostart with it).
func taskSpecs(sid string) (app, logon elevate.TaskSpec, err error) {
	exe, err := elevate.Executable()
	if err != nil {
		return
	}
	app = elevate.TaskSpec{Name: elevate.TaskApp, Exe: exe, Args: "--from-task", SID: sid}
	logon = elevate.TaskSpec{Name: elevate.TaskAutostart, Exe: exe, Args: "--from-task --minimized", SID: sid, AtLogon: true}
	return
}

// syncTasks makes the scheduled tasks match the settings. Needs administrator rights.
func syncTasks(sid string, admin, autostart bool) error {
	app, logon, err := taskSpecs(sid)
	if err != nil {
		return err
	}
	_ = elevate.DeleteTask(elevate.TaskOldHelper) // 0.2.0 helper, no longer used
	if !admin {
		if err := elevate.DeleteTask(elevate.TaskApp); err != nil {
			return err
		}
		return elevate.DeleteTask(elevate.TaskAutostart)
	}
	if err := elevate.CreateTask(app); err != nil {
		return err
	}
	if autostart {
		return elevate.CreateTask(logon)
	}
	return elevate.DeleteTask(elevate.TaskAutostart)
}

// runTaskSync is the elevated one-shot started through UAC by applyTasks.
func runTaskSync(l launchArgs) int {
	fail := func(code int, err error) int {
		if l.result != "" && err != nil {
			_ = os.WriteFile(l.result, []byte(err.Error()), 0o600)
		}
		return code
	}
	if !elevate.IsAdmin() {
		return fail(elevate.CodeNotAdmin, elevate.ExitError(elevate.CodeNotAdmin))
	}
	sid, err := elevate.UserSID()
	if err != nil {
		return fail(elevate.CodeFailed, err)
	}
	if sid != l.userSID {
		return fail(elevate.CodeOtherUser, elevate.ExitError(elevate.CodeOtherUser))
	}
	if err := syncTasks(sid, l.admin, l.autostart); err != nil {
		return fail(elevate.CodeFailed, err)
	}
	return elevate.CodeOK
}

// applyTasks runs syncTasks here when elevated, else through one UAC prompt.
func applyTasks(dataDir string, admin, autostart bool) error {
	sid, err := elevate.UserSID()
	if err != nil {
		return err
	}
	if elevate.IsAdmin() {
		return syncTasks(sid, admin, autostart)
	}
	result := filepath.Join(dataDir, fmt.Sprintf("task-result-%d.txt", os.Getpid()))
	_ = os.Remove(result)
	defer os.Remove(result)
	p, err := elevate.Launch([]string{"--task-sync", "--user-sid", sid, "--admin", b01(admin), "--autostart", b01(autostart), "--result", result})
	if err != nil {
		return err
	}
	defer p.Close()
	exited, code := p.Wait(2 * time.Minute)
	if !exited {
		return fmt.Errorf("настройка задачи Windows не завершилась за 2 минуты")
	}
	if code == 0 {
		return nil
	}
	if b, err := os.ReadFile(result); err == nil && len(b) > 0 {
		return fmt.Errorf("%s", strings.TrimSpace(string(b)))
	}
	return elevate.ExitError(code)
}

// startViaTask: with "always run as administrator" a normal start hands over to the task
// (elevated, no UAC prompt) and exits. Returns true when the task took over.
func startViaTask(l launchArgs, sid string) bool {
	if elevate.IsAdmin() || l.fromTask || l.elevatedFrom != 0 {
		return false
	}
	app, _, err := taskSpecs(sid)
	if err != nil {
		return false
	}
	info, ok := elevate.QueryTask(elevate.TaskApp)
	if !ok || !info.Matches(app) {
		return false // no task, or it points to another copy of Luch: start normally
	}
	if err := elevate.RunTask(elevate.TaskApp); err != nil {
		log.Printf("задача запуска от администратора: %v", err)
		return false
	}
	// Wait for the elevated copy to answer, then pass on a link if there is one.
	msg := elevate.Message{Op: "show"}
	if l.open != "" {
		msg = elevate.Message{Op: "open", Link: l.open}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := elevate.Notify(sid, msg, 2*time.Second); err == nil && r.OK {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return true // the task started; it will show its own window
}

// relauncher returns the RestartAsAdmin implementation. handoff receives the PID of the
// elevated copy once it has checked that it can take over.
func relauncher(sid string, handoff <-chan int, quit func()) func(serverID string) error {
	return func(serverID string) error {
		if serverID == "" {
			serverID = "auto"
		}
		p, err := elevate.Launch([]string{"--elevated-from", strconv.Itoa(os.Getpid()), "--user-sid", sid, "--connect", serverID})
		if err != nil {
			return err
		}
		defer p.Close()
		exitCh := make(chan uint32, 1)
		go func() {
			if exited, code := p.Wait(-1); exited {
				exitCh <- code
			}
		}()
		select {
		case <-handoff:
			go quit()
			return nil
		case code := <-exitCh:
			if code == 0 {
				return fmt.Errorf("копия с правами администратора закрылась, не начав работу")
			}
			return elevate.ExitError(code)
		case <-time.After(60 * time.Second):
			return fmt.Errorf("копия с правами администратора не ответила за 60 секунд")
		}
	}
}

// connectTarget turns --connect into a server ID ("" = auto).
func connectTarget(v string) string {
	if v == "auto" {
		return ""
	}
	return v
}

var _ = model.Status{}
