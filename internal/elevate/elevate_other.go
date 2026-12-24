//go:build !windows

package elevate

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// IsAdmin: root.
func IsAdmin() bool { return os.Geteuid() == 0 }

// UserSID is the numeric user id outside Windows.
func UserSID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// Executable is the absolute path of this program.
func Executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

// Proc is unused outside Windows.
type Proc struct{ PID int }

// Launch is not offered outside Windows.
func Launch(args []string) (*Proc, error) { return nil, ErrUnsupported }

func (p *Proc) Wait(d time.Duration) (bool, uint32) { return true, CodeFailed }
func (p *Proc) Close()                              {}

// WaitPID waits up to d for pid to exit.
func WaitPID(pid int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) != nil {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func CreateTask(TaskSpec) error          { return ErrUnsupported }
func CreateTaskRaw(string, []byte) error { return ErrUnsupported }
func DeleteTask(string) error            { return nil }
func QueryTask(string) (TaskInfo, bool)  { return TaskInfo{}, false }
func RunTask(string) error               { return ErrUnsupported }

func sockPath(sid string) string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "luch-"+sid+".sock")
}

// Instance is the running copy's lock (a unix socket).
type Instance struct {
	ln   net.Listener
	lock *os.File
}

// Acquire takes the per-user lock. ok=false: another copy runs.
func Acquire(sid string) (*Instance, bool, error) {
	p := sockPath(sid)
	f, err := os.OpenFile(p+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false, nil
	}
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		f.Close()
		return nil, false, err
	}
	return &Instance{ln: ln, lock: f}, true, nil
}

// AcquireWait retries Acquire for up to d.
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

// Serve answers messages from new copies.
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

// Release frees the lock.
func (i *Instance) Release() {
	if i == nil {
		return
	}
	if i.ln != nil {
		_ = i.ln.Close()
	}
	if i.lock != nil {
		_ = i.lock.Close()
		i.lock = nil
	}
}

// Notify sends m to the running copy.
func Notify(sid string, m Message, timeout time.Duration) (Reply, error) {
	c, err := net.DialTimeout("unix", sockPath(sid), timeout)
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
