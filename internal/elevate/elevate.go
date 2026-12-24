// Package elevate is how Luch gets administrator rights for TUN without a UAC prompt on
// every connect, and how it keeps one copy of itself running.
//
// Windows:
//   - TUN needs an elevated process. When the person picks TUN without rights, the app asks
//     and restarts itself through UAC ("runas"). The new elevated copy checks that it runs
//     as the same Windows user (DPAPI keys in data/ belong to that user), tells the old copy
//     over the instance pipe, waits until the old copy has restored the system proxy and
//     exited, then continues the connection.
//   - "Always run as administrator": a scheduled task \Luch\App (and \Luch\Autostart with a
//     logon trigger) runs Luch.exe with highest privileges for this user. A normal start
//     sees the task and starts it instead (no UAC), then exits.
//   - One instance per user: a named mutex plus a named pipe that both a normal and an
//     elevated copy can open, so a second start shows the window or passes a link even
//     across integrity levels (window messages are blocked there by UIPI).
//
// Linux: root counts as administrator; restarting with rights is not offered.
package elevate

import "errors"

// Exit codes of the elevated child started by Relaunch, read by the old copy.
const (
	CodeOK        = 0
	CodeNotAdmin  = 2 // the child still has no rights
	CodeOtherUser = 3 // UAC was confirmed with another account's password
	CodeNoData    = 4 // the child cannot decrypt data/ (DPAPI)
	CodeFailed    = 5
)

// ErrCancelled: the person answered "No" in the UAC prompt.
var ErrCancelled = errors.New("запрос прав администратора отклонён")

// ErrUnsupported: this system cannot restart with rights from the app.
var ErrUnsupported = errors.New("перезапуск с правами администратора здесь не поддерживается: запустите программу от root")

// ExitError explains a child's exit code in Russian.
func ExitError(code uint32) error {
	switch code {
	case CodeOK:
		return nil
	case CodeNotAdmin:
		return errors.New("Windows запустила программу без прав администратора")
	case CodeOtherUser:
		return errors.New("права администратора выданы под другой учётной записью. Luch хранит ключи подписок под вашей учётной записью Windows, под другой их не прочесть. Войдите в Windows под своей учётной записью с правами администратора или подключайтесь в режиме «Системный прокси»")
	case CodeNoData:
		return errors.New("под правами администратора не удалось прочесть сохранённые данные (папка data). Подключайтесь в режиме «Системный прокси» или запустите Luch от администратора вручную")
	}
	return errors.New("перезапуск с правами администратора не удался (код " + itoa(int(code)) + ")")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// Message travels over the instance pipe from a new copy to the running one.
type Message struct {
	Op   string `json:"op"`             // show | open | handoff
	Link string `json:"link,omitempty"` // op=open
	PID  int    `json:"pid,omitempty"`  // op=handoff: the elevated child
}

// Reply to a Message.
type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
