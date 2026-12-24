package elevate

import (
	"encoding/xml"
	"strings"
	"unicode/utf16"
)

// Task names (folder \Luch\). \Luch\Helper is the 0.2.0 helper task, removed when seen.
const (
	TaskApp       = `\Luch\App`
	TaskAutostart = `\Luch\Autostart`
	TaskOldHelper = `\Luch\Helper`
)

// TaskSpec is one scheduled task that starts Luch.exe elevated for one user.
type TaskSpec struct {
	Name    string
	Exe     string
	Args    string
	SID     string
	AtLogon bool // logon trigger for this user (autostart)
}

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// TaskXMLText is the task definition. schtasks /create /xml only accepts UTF-16 files;
// 0.2.0 wrote UTF-8 with encoding="UTF-8" and schtasks refused it ("unable to switch the
// encoding"), which broke TUN setup.
func TaskXMLText(t TaskSpec) string {
	triggers := ""
	if t.AtLogon {
		triggers = `<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + xmlText(t.SID) + `</UserId><Delay>PT5S</Delay></LogonTrigger></Triggers>`
	}
	dir := t.Exe
	if i := strings.LastIndexAny(dir, `\/`); i >= 0 {
		dir = dir[:i]
	}
	return `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" +
		`<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` +
		`<RegistrationInfo><Description>Luch: запуск с правами администратора без запроса UAC</Description></RegistrationInfo>` +
		triggers +
		`<Principals><Principal id="Author"><UserId>` + xmlText(t.SID) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>` +
		`<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings>` +
		`<Actions Context="Author"><Exec><Command>` + xmlText(t.Exe) + `</Command><Arguments>` + xmlText(t.Args) + `</Arguments><WorkingDirectory>` + xmlText(dir) + `</WorkingDirectory></Exec></Actions></Task>`
}

// TaskXML is TaskXMLText encoded as UTF-16 LE with a byte order mark, as schtasks wants.
func TaskXML(t TaskSpec) []byte {
	return utf16LE(TaskXMLText(t))
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xff, 0xfe
	for i, c := range u {
		b[2+2*i] = byte(c)
		b[3+2*i] = byte(c >> 8)
	}
	return b
}

// decodeTaskXML turns schtasks /query /xml output (UTF-16 with BOM, or plain bytes) into
// text without the XML declaration (Go's decoder rejects encoding="UTF-16" on UTF-8 text).
func decodeTaskXML(b []byte) string {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+i*2]) | uint16(b[3+i*2])<<8
		}
		b = []byte(string(utf16.Decode(u)))
	}
	s := strings.TrimPrefix(string(b), "\ufeff")
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "<?xml") {
		if i := strings.Index(t, "?>"); i >= 0 {
			s = t[i+2:]
		}
	}
	return s
}

// TaskInfo is what an installed task runs.
type TaskInfo struct {
	Exe, Args, SID, RunLevel, LogonType string
	AtLogon                             bool
}

// ParseTaskXML reads the parts of a task definition we check.
func ParseTaskXML(b []byte) (TaskInfo, error) {
	var t struct {
		Triggers struct {
			Logon []struct {
				UserID string `xml:"UserId"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Principals struct {
			Principal struct {
				UserID string `xml:"UserId"`
				Logon  string `xml:"LogonType"`
				Level  string `xml:"RunLevel"`
			} `xml:"Principal"`
		} `xml:"Principals"`
		Actions struct {
			Exec struct {
				Command   string `xml:"Command"`
				Arguments string `xml:"Arguments"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(decodeTaskXML(b)), &t); err != nil {
		return TaskInfo{}, err
	}
	p := t.Principals.Principal
	return TaskInfo{Exe: t.Actions.Exec.Command, Args: t.Actions.Exec.Arguments, SID: p.UserID, RunLevel: p.Level, LogonType: p.Logon, AtLogon: len(t.Triggers.Logon) > 0}, nil
}

// Matches reports whether an installed task runs exactly spec.
func (i TaskInfo) Matches(spec TaskSpec) bool {
	return strings.EqualFold(i.Exe, spec.Exe) && i.Args == spec.Args && i.SID == spec.SID &&
		i.RunLevel == "HighestAvailable" && i.LogonType == "InteractiveToken" && i.AtLogon == spec.AtLogon
}

// Old020TaskXML is the definition 0.2.0 wrote (UTF-8 bytes, encoding="UTF-8"), kept only so
// the Windows check can show that schtasks refuses it.
func Old020TaskXML(exe, sid string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="User"><UserId>` + xmlText(sid) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Actions Context="User"><Exec><Command>` + xmlText(exe) + `</Command><Arguments>--helper</Arguments></Exec></Actions></Task>`)
}
