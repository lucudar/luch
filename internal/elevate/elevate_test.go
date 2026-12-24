package elevate

import (
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestTaskXMLIsUTF16WithBOM(t *testing.T) {
	spec := TaskSpec{Name: TaskApp, Exe: `C:\Users\Иван & Co\Luch\Luch.exe`, Args: "--from-task", SID: "S-1-5-21-1-2-3-1001"}
	b := TaskXML(spec)
	if b[0] != 0xff || b[1] != 0xfe {
		t.Fatalf("no UTF-16 LE BOM: % x", b[:2])
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
	}
	text := string(utf16.Decode(u))
	if !strings.HasPrefix(text, `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Fatalf("declaration: %.60s", text)
	}
	if strings.Contains(text, "UTF-8") {
		t.Fatal("UTF-8 declaration is what schtasks refused in 0.2.0")
	}
	info, err := ParseTaskXML(b)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Matches(spec) {
		t.Fatalf("round trip: %+v", info)
	}
	if !strings.Contains(text, "Иван &amp; Co") {
		t.Fatal("path not escaped")
	}
	logon := spec
	logon.AtLogon = true
	li, err := ParseTaskXML(TaskXML(logon))
	if err != nil || !li.AtLogon || !li.Matches(logon) || li.Matches(spec) {
		t.Fatalf("logon trigger: %+v %v", li, err)
	}
}

func TestParseTaskXMLFromSchtasksQuery(t *testing.T) {
	// schtasks /query /xml prints UTF-16 with a UTF-16 declaration.
	spec := TaskSpec{Exe: `C:\L\Luch.exe`, Args: "--from-task", SID: "S-1-5-21-9"}
	info, err := ParseTaskXML(utf16LE(TaskXMLText(spec)))
	if err != nil || !info.Matches(spec) {
		t.Fatalf("%+v %v", info, err)
	}
	// and plain text without BOM
	info, err = ParseTaskXML([]byte(TaskXMLText(spec)))
	if err != nil || !info.Matches(spec) {
		t.Fatalf("%+v %v", info, err)
	}
	other := spec
	other.SID = "S-1-5-21-10"
	if info.Matches(other) {
		t.Fatal("matches another user")
	}
}

func TestOld020XMLDeclaresUTF8(t *testing.T) {
	if !strings.Contains(string(Old020TaskXML(`C:\x.exe`, "S-1")), `encoding="UTF-8"`) {
		t.Fatal("the 0.2.0 reproduction must keep its UTF-8 declaration")
	}
}

func TestExitErrors(t *testing.T) {
	if ExitError(CodeOK) != nil {
		t.Fatal("ok is not an error")
	}
	for _, c := range []uint32{CodeNotAdmin, CodeOtherUser, CodeNoData, 77} {
		if e := ExitError(c); e == nil || e.Error() == "" {
			t.Fatalf("code %d", c)
		}
	}
	if !strings.Contains(ExitError(77).Error(), "77") {
		t.Fatal("unknown code not shown")
	}
}

func TestInstanceLockAndNotify(t *testing.T) {
	// On Windows the id goes into the object's SDDL, so it must be a real SID (main.go passes
	// UserSID()); elsewhere it only names the lock file.
	sid := "test-" + strings.ReplaceAll(t.Name(), "/", "-")
	if runtime.GOOS == "windows" {
		s, err := UserSID()
		if err != nil {
			t.Fatal(err)
		}
		sid = s
	}
	a, ok, err := Acquire(sid)
	if err != nil || !ok {
		t.Fatalf("first acquire: %v %v", ok, err)
	}
	got := make(chan Message, 1)
	a.Serve(func(m Message) Reply { got <- m; return Reply{OK: true} })
	if _, ok2, _ := Acquire(sid); ok2 {
		t.Fatal("second copy got the lock")
	}
	r, err := Notify(sid, Message{Op: "open", Link: "happ://add/https://example.com/s"}, 2*time.Second)
	if err != nil || !r.OK {
		t.Fatalf("notify: %+v %v", r, err)
	}
	if m := <-got; m.Op != "open" || m.Link == "" {
		t.Fatalf("message %+v", m)
	}
	a.Release()
	b, ok, err := AcquireWait(sid, 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("after release: %v %v", ok, err)
	}
	b.Release()
}
