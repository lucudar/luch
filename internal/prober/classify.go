package prober

import (
	"fmt"
	"time"

	"luch/internal/model"
)

// Result is what one probe saw, before it is turned into a state.
type Result struct {
	DirectChecked bool          // a plain TCP connect to the server was tried
	DirectErr     error         // its error
	DirectMs      int           // its time
	TunnelMs      int           // time until the connection to the test host through the server was ready
	Status        int           // HTTP status from the test host, 0 = none
	FirstByteMs   int           // time to the first response byte
	Bytes         int64         // body bytes received
	BodyTime      time.Duration // from first body byte to the end of reading
	Stalled       bool          // no new bytes for StallTimeout
	Complete      bool          // read to the target size or to a clean end of a big enough body
	Err           error         // the error that ended the probe, if any
}

// Classify turns a Result into a model.Probe state with a reason in Russian.
//
//	ok      enough bytes came at a normal speed
//	slow    enough bytes came, but slowly or after a long wait
//	frozen  some bytes came, then the flow stopped: the ~16 KB freeze TSPU applies
//	blocked the server answers TCP, but nothing (or a cut-off trickle) gets through it
//	down    the server does not even accept a TCP connection, or the core refused it
//	unknown the test host itself answered with an error, the server could not be judged
func Classify(r Result, o Options) (state, reason string, kbps int) {
	o = o.withDefaults()
	if r.BodyTime > 0 && r.Bytes > 0 {
		kbps = int(float64(r.Bytes*8) / r.BodyTime.Seconds() / 1000)
	}
	if r.Status != 0 && (r.Status < 200 || r.Status > 299) {
		return model.ProbeUnknown, fmt.Sprintf("проверочный адрес ответил %d, сервер не оценить", r.Status), kbps
	}
	switch {
	case r.Bytes >= o.MinBytes && (r.Complete || !r.Stalled):
		if kbps > 0 && kbps < o.SlowKbps {
			return model.ProbeSlow, fmt.Sprintf("работает, но медленно: %d кбит/с", kbps), kbps
		}
		if r.FirstByteMs > o.SlowFirstByteMs {
			return model.ProbeSlow, fmt.Sprintf("работает, но первый ответ пришёл через %.1f с", float64(r.FirstByteMs)/1000), kbps
		}
		return model.ProbeOK, "", kbps
	case r.Bytes > 0 && r.Stalled:
		return model.ProbeFrozen, fmt.Sprintf("данные остановились после %s: так выглядит заморозка соединения (ТСПУ)", kb(r.Bytes)), kbps
	case r.Bytes > 0:
		return model.ProbeBlocked, fmt.Sprintf("соединение оборвалось после %s", kb(r.Bytes)), kbps
	case r.DirectChecked && r.DirectErr != nil:
		return model.ProbeDown, "сервер не принимает подключение: выключен или его адрес заблокирован", 0
	case r.Status != 0:
		return model.ProbeFrozen, "ответ начался, но данные не пошли", 0
	default:
		why := "через сервер ничего не проходит: блокировка по протоколу или неверные ключи"
		if !r.DirectChecked {
			why = "через сервер ничего не проходит: сервер выключен, заблокирован или ключи неверны"
		}
		return model.ProbeBlocked, why, 0
	}
}

func kb(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d Б", n)
	}
	return fmt.Sprintf("%d КБ", n/1024)
}
