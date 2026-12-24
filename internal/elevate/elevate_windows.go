//go:build windows

package elevate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// IsAdmin reports whether this process runs elevated.
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// UserSID is the SID of the account this process runs as.
func UserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Executable is the absolute path of Luch.exe.
func Executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

// shellExecuteInfo is SHELLEXECUTEINFOW (shellapi.h); 112 bytes on Windows amd64.
type shellExecuteInfo struct {
	Size                              uint32
	Mask                              uint32
	Window                            uintptr
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance                          uintptr
	IDList                            uintptr
	Class                             *uint16
	ClassKey                          uintptr
	HotKey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// Proc is a process started by Launch.
type Proc struct {
	h   windows.Handle
	PID int
}

// Launch starts this executable with args through UAC. It returns once the person has
// answered the prompt: ErrCancelled for "No".
func Launch(args []string) (*Proc, error) {
	exe, err := Executable()
	if err != nil {
		return nil, err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = windows.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	// SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI
	si := shellExecuteInfo{Mask: 0x40 | 0x100 | 0x400, Verb: verb, File: file, Parameters: params, Directory: dir, Show: 1}
	si.Size = uint32(unsafe.Sizeof(si))
	r, _, callErr := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&si)))
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return nil, ErrCancelled
		}
		return nil, fmt.Errorf("запуск с правами администратора: %w", callErr)
	}
	if si.Process == 0 {
		return nil, errors.New("запуск с правами администратора: Windows не вернула процесс")
	}
	pid, _ := windows.GetProcessId(si.Process)
	return &Proc{h: si.Process, PID: int(pid)}, nil
}

// Wait waits up to d for the process to exit. exited=false means it still runs.
func (p *Proc) Wait(d time.Duration) (exited bool, code uint32) {
	ms := uint32(windows.INFINITE)
	if d >= 0 {
		ms = uint32(d / time.Millisecond)
	}
	ev, err := windows.WaitForSingleObject(p.h, ms)
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		return false, 0
	}
	_ = windows.GetExitCodeProcess(p.h, &code)
	return true, code
}

// Close releases the handle.
func (p *Proc) Close() { _ = windows.CloseHandle(p.h) }

// WaitPID waits up to d for another process to exit (true if it is gone).
func WaitPID(pid int, d time.Duration) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true // already gone (or never existed)
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, uint32(d/time.Millisecond))
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// ---- scheduled tasks ----

func schtasks(args ...string) ([]byte, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(sys, "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.CombinedOutput()
}

var procMultiByteToWideChar = windows.NewLazySystemDLL("kernel32.dll").NewProc("MultiByteToWideChar")

// consoleText decodes schtasks' console output: our GUI process has no console, so it
// writes in the OEM code page (866 on Russian Windows).
func consoleText(b []byte) string {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 {
		return ""
	}
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		return strings.TrimSpace(decodeTaskXML(b))
	}
	n, _, _ := procMultiByteToWideChar.Call(1 /*CP_OEMCP*/, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	if n == 0 {
		return string(b)
	}
	u := make([]uint16, n)
	procMultiByteToWideChar.Call(1, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&u[0])), n)
	return strings.Join(strings.Fields(string(utf16.Decode(u))), " ")
}

// TaskError carries schtasks' own words, so the real reason reaches the screen.
type TaskError struct {
	Op     string
	Output string
	Err    error
}

func (e *TaskError) Error() string {
	msg := "планировщик заданий Windows (" + e.Op + ")"
	if e.Output != "" {
		return msg + ": " + e.Output
	}
	return msg + ": " + e.Err.Error()
}
func (e *TaskError) Unwrap() error { return e.Err }

// CreateTask registers (or replaces) a task. Needs administrator rights.
func CreateTask(t TaskSpec) error {
	return createTaskXML(t.Name, TaskXML(t))
}

func createTaskXML(name string, xmlBytes []byte) error {
	f, err := os.CreateTemp("", "luch-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(xmlBytes)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if out, err := schtasks("/create", "/tn", name, "/xml", f.Name(), "/f"); err != nil {
		return &TaskError{Op: "создание задачи", Output: consoleText(out), Err: err}
	}
	return nil
}

// CreateTaskRaw registers a task from raw XML bytes (Windows check only).
func CreateTaskRaw(name string, xmlBytes []byte) error { return createTaskXML(name, xmlBytes) }

// DeleteTask removes a task; a missing task is not an error.
func DeleteTask(name string) error {
	if _, ok := QueryTask(name); !ok {
		return nil
	}
	if out, err := schtasks("/delete", "/tn", name, "/f"); err != nil {
		return &TaskError{Op: "удаление задачи", Output: consoleText(out), Err: err}
	}
	return nil
}

// QueryTask reads an installed task.
func QueryTask(name string) (TaskInfo, bool) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return TaskInfo{}, false
	}
	cmd := exec.Command(filepath.Join(sys, "schtasks.exe"), "/query", "/tn", name, "/xml")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return TaskInfo{}, false
	}
	info, err := ParseTaskXML(out)
	return info, err == nil
}

// RunTask starts a task now.
func RunTask(name string) error {
	if out, err := schtasks("/run", "/tn", name); err != nil {
		return &TaskError{Op: "запуск задачи", Output: consoleText(out), Err: err}
	}
	return nil
}

// ---- one instance per user ----

func pipeName(sid string) string { return `\\.\pipe\luch-` + sid }

// The SDDL lets this user (and SYSTEM) open the objects from a normal or an elevated copy:
// the Medium mandatory label with no-write-up admits medium-integrity clients.
func sddl(sid string) string { return "D:P(A;;GA;;;SY)(A;;GA;;;" + sid + ")S:(ML;;NW;;;ME)" }

// Instance is held by the one running copy.
type Instance struct {
	mutex windows.Handle
	ln    net.Listener
}

// Acquire takes the per-user instance lock. ok=false means another copy runs.
func Acquire(sid string) (*Instance, bool, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl(sid))
	if err != nil {
		return nil, false, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(`Local\Luch-Instance-` + sid)
	h, err := windows.CreateMutex(sa, true, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	ln, err := winio.ListenPipe(pipeName(sid), &winio.PipeConfig{SecurityDescriptor: sddl(sid), InputBufferSize: 65536, OutputBufferSize: 4096})
	if err != nil {
		windows.ReleaseMutex(h)
		windows.CloseHandle(h)
		return nil, false, fmt.Errorf("канал экземпляра: %w", err)
	}
	return &Instance{mutex: h, ln: ln}, true, nil
}

// AcquireWait retries Acquire for up to d (the previous copy is still exiting).
func AcquireWait(sid string, d time.Duration) (*Instance, bool, error) {
	deadline := time.Now().Add(d)
	for {
		in, ok, err := Acquire(sid)
		if ok || err != nil || time.Now().After(deadline) {
			return in, ok, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Serve answers messages from new copies until Release.
func (i *Instance) Serve(handle func(Message) Reply) {
	go func() {
		for {
			c, err := i.ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 4096), 128*1024)
				if !sc.Scan() {
					return
				}
				var m Message
				r := Reply{Error: "неверное сообщение"}
				if json.Unmarshal(sc.Bytes(), &m) == nil {
					r = handle(m)
				}
				b, _ := json.Marshal(r)
				_, _ = c.Write(append(b, '\n'))
			}(c)
		}
	}()
}

// Release lets the next copy take over.
func (i *Instance) Release() {
	if i == nil {
		return
	}
	if i.ln != nil {
		_ = i.ln.Close()
	}
	if i.mutex != 0 {
		windows.ReleaseMutex(i.mutex)
		windows.CloseHandle(i.mutex)
		i.mutex = 0
	}
}

// Notify sends m to the running copy and returns its reply.
func Notify(sid string, m Message, timeout time.Duration) (Reply, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var c net.Conn
	var err error
	for {
		c, err = winio.DialPipeContext(ctx, pipeName(sid))
		if err == nil || ctx.Err() != nil || !(errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		return Reply{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(m)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return Reply{}, err
	}
	var r Reply
	sc := bufio.NewScanner(c)
	if !sc.Scan() {
		return Reply{}, errors.New("работающая копия не ответила")
	}
	err = json.Unmarshal(sc.Bytes(), &r)
	return r, err
}
