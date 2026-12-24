package subs

import (
	"strings"
	"testing"

	"luch/internal/model"
)

func TestSummaryCountsReadyAndRejectedRows(t *testing.T) {
	servers := []model.Server{
		{Protocol: "hy2"},
		{Protocol: "hysteria2", Unsupported: "Полный pin сертификата с параметрами sing-box не поддерживается"},
		{Protocol: "hysteria", Notes: []string{"пробный режим"}},
		{Protocol: "vless"},
		{Protocol: "vless", Unsupported: "Некорректный адрес или порт сервера"},
		{Protocol: "naive", Unsupported: "Naive в этой сборке не поддерживается"},
	}
	want := "Получено серверов: 6; hysteria1=1 (доступно=1); hysteria2=2 (доступно=1; отклонено: TLS/сертификат/проверка сервера=1); naive=1 (доступно=0; отклонено: нет поддержки в сборке=1); vless=2 (доступно=1; отклонено: адрес/порт/диапазон=1)"
	if got := Summary(servers); got != want {
		t.Fatalf("summary:\n%s\nwant:\n%s", got, want)
	}
	for i, j := 0, len(servers)-1; i < j; i, j = i+1, j-1 {
		servers[i], servers[j] = servers[j], servers[i]
	}
	if got := Summary(servers); got != want {
		t.Fatal("summary depends on server order")
	}
	if got := Summary(nil); got != "Получено серверов: 0" {
		t.Fatalf("empty refresh: %s", got)
	}
}

func TestSummaryNeverEchoesProviderOrStoredInput(t *testing.T) {
	const secret = "PRIVATE-provider.example/token-credential"
	for _, reason := range []string{
		secret,
		"TLS " + secret,
		"Некорректный адрес " + secret,
		"пароль " + secret,
		"цепочка " + secret,
		"Naive " + secret,
		"транспорт " + secret,
		"протокол " + secret,
		"параметры " + secret,
	} {
		got := Summary([]model.Server{{
			Protocol: secret, Name: secret, Address: secret, SubID: secret,
			ID: secret, Unsupported: reason, Notes: []string{secret},
			Outbound: []byte(secret), FullConfig: []byte(secret), SingBox: []byte(secret),
		}})
		if strings.Contains(got, secret) || !strings.Contains(got, "other=1") || !strings.Contains(got, "отклонено:") {
			t.Fatalf("unsafe or uncounted row: %s", got)
		}
	}
}

func TestSummaryProtocolAliasesAndRejectionCategories(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"HYSTERIA", "hysteria1"}, {"hy2", "hysteria2"},
		{"ss", "shadowsocks"}, {"VMess", "vmess"}, {"socks", "socks"},
		{"vless\nsecret", "other"}, {"unknown", "other"},
	} {
		if got := logProtocol(tc.input); got != tc.want {
			t.Fatalf("%q: got %q, want %q", tc.input, got, tc.want)
		}
	}
	for _, tc := range []struct{ input, want string }{
		{"Зашифрованная ссылка другого приложения не поддерживается", "зашифрованный импорт"},
		{"SSH требует явно заданного ключа хоста", "TLS/сертификат/проверка сервера"},
		{"Некорректный список портов Hysteria", "адрес/порт/диапазон"},
		{"TUIC v5 требует UUID и пароль", "аутентификация"},
		{"Outbound sing-box содержит внешние зависимости, файлы или системные параметры", "цепочка/внешние зависимости"},
		{"Naive в этой сборке не поддерживается", "нет поддержки в сборке"},
		{"Этот шифр Shadowsocks не поддерживается", "транспорт/шифрование"},
		{"Поддерживается только Hysteria версии 2", "протокол/версия"},
		{"Некорректные параметры Hysteria2", "формат/параметры конфигурации"},
		{"unknown secret", "неподдерживаемая конфигурация"},
	} {
		if got := rejectionCategory(tc.input); got != tc.want {
			t.Fatalf("%q: got %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSummaryRejectionNamesParameterWithoutItsValue(t *testing.T) {
	const value = "PRIVATE-credential-value"
	for _, tc := range []struct{ reason, parameter string }{
		{"Параметр fm: неизвестная маска " + value, "fm"},
		{"Параметр pinSHA256: некорректный pin " + value, "pinSHA256"},
		{"Параметр obfs: неизвестная обфускация " + value, "obfs"},
		{"Параметр неизвестный: неизвестный формат " + value, "неизвестный"},
	} {
		got := Summary([]model.Server{{Protocol: "hysteria2", Unsupported: tc.reason}})
		if !strings.Contains(got, "[параметр "+tc.parameter+"]") || strings.Contains(got, value) {
			t.Fatalf("missing parameter name or leaked value: %s", got)
		}
	}
	for _, key := range []string{
		"provider.example", "https://provider.example/token",
		"a/b", "a@b", "x\nsecret", strings.Repeat("x", 33),
	} {
		got := Summary([]model.Server{{Protocol: "hysteria2", Unsupported: "Параметр " + key + ": " + value}})
		if strings.Contains(got, "[параметр") || strings.Contains(got, value) {
			t.Fatalf("echoed unsafe key: %s", got)
		}
	}
}
