package app

import (
	"testing"

	"luch/internal/model"
)

func TestWithCountry(t *testing.T) {
	ss := []model.Server{
		{Name: "🇳🇱 Нидерланды · Амстердам (Reality, Vision) [VIP] до 1 Гбит/с"},
		{Name: "Германия 🇩🇪 | XHTTP"},
		{Name: "Резервный сервер (обход белых списков) 🚀"},
		{Name: "🇺🇸"},
		{Name: "уже указано", Country: "FI"},
	}
	withCountry(ss)
	want := []struct{ cc, name string }{
		{"NL", "Нидерланды · Амстердам (Reality, Vision) [VIP] до 1 Гбит/с"},
		{"DE", "Германия | XHTTP"},
		{"", "Резервный сервер (обход белых списков) 🚀"},
		{"US", "🇺🇸"},
		{"FI", "уже указано"},
	}
	for i, w := range want {
		if ss[i].Country != w.cc || ss[i].Name != w.name {
			t.Errorf("%d: got %q %q, want %q %q", i, ss[i].Country, ss[i].Name, w.cc, w.name)
		}
	}
}
