package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func raw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func TestTrayView(t *testing.T) {
	var s trayState
	if v := s.view(); v.Icon != "err" || !strings.Contains(v.Status, "سرویس") {
		t.Fatalf("service down: %+v", v)
	}
	if !s.apply("service", raw(map[string]bool{"up": true})) {
		t.Fatal("service change not reported")
	}
	if v := s.view(); v.Icon != "off" || v.Status != "وصل نیست" || v.Active {
		t.Fatalf("idle: %+v", v)
	}
	s.apply("status", raw(map[string]string{"state": "connecting", "profileId": "a", "profileName": "Germany"}))
	if v := s.view(); v.Icon != "busy" || !v.Active || v.Status != "در حال اتصال…: Germany" {
		t.Fatalf("connecting: %+v", v)
	}
	s.apply("status", raw(map[string]string{"state": "connected", "profileId": "a", "profileName": "Germany"}))
	if s.apply("status", raw(map[string]string{"state": "connected", "profileId": "a", "profileName": "Germany"})) {
		t.Fatal("same status reported as a change")
	}
	if !s.apply("settings", raw(map[string]string{"language": "en"})) {
		t.Fatal("language change not reported")
	}
	v := s.view()
	if v.Icon != "on" || v.Status != "Connected: Germany" || v.Tooltip != "Green Ping Client · Connected: Germany" || v.Labels["disconnect"] != "Disconnect" {
		t.Fatalf("connected: %+v", v)
	}
	s.setProfiles([]trayProfile{{ID: "b", Name: "B", Order: 2}, {ID: "a", Name: "A", Order: 1}})
	if v := s.view(); len(v.Configs) != 2 || v.Configs[0].ID != "a" || v.Current != "a" {
		t.Fatalf("profiles: %+v", v)
	}
	s.apply("status", raw(map[string]string{"state": "error"}))
	if v := s.view(); v.Icon != "err" || v.Active {
		t.Fatalf("error: %+v", v)
	}
	s.apply("status", raw(map[string]any{"state": "error", "blocked": true}))
	if v := s.view(); !v.Blocked || v.Status != "Connection failed · Internet closed (kill switch)" || v.Labels["unblock"] == "" {
		t.Fatalf("blocked: %+v", v)
	}
	s.apply("status", raw(map[string]any{"state": "reconnecting", "blocked": true}))
	if v := s.view(); v.Blocked || !v.Active {
		t.Fatalf("reconnecting: %+v", v)
	}
	long := strings.Repeat("x", 300)
	s.apply("status", raw(map[string]string{"state": "connected", "profileId": "a", "profileName": long}))
	if v := s.view(); len([]rune(v.Tooltip)) > 121 {
		t.Fatalf("tooltip too long: %d", len([]rune(v.Tooltip)))
	}
}

func TestTrayNotification(t *testing.T) {
	s := trayState{lang: "fa"}
	title, body := s.notification(raw(map[string]any{"kind": "connected", "data": map[string]string{"profile": "Germany"}}), nil)
	if title != "Green Ping Client" || body != "به «Germany» وصل شدید" {
		t.Fatalf("%q %q", title, body)
	}
	_, body = s.notification(raw(map[string]any{"kind": "failover", "data": map[string]string{"from": "a", "to": "b"}}), func(id string) string { return map[string]string{"b": "Turkey"}[id] })
	if body != "کانفیگ قبلی کار نکرد؛ به «Turkey» وصل شدید" {
		t.Fatalf("%q", body)
	}
	_, body = s.notification(raw(map[string]any{"kind": "disconnected", "data": map[string]any{"profile": "X", "blocked": true}}), nil)
	if body != "اتصال «X» قطع شد و کیل‌سوییچ اینترنت را بسته است" {
		t.Fatalf("%q", body)
	}
	_, body = s.notification(raw(map[string]any{"kind": "update", "data": map[string]any{"version": "1.0.2"}}), nil)
	if body != "نسخه ۱.۰.۲ آماده است" {
		t.Fatalf("%q", body)
	}
	s.lang = "en"
	_, body = s.notification(raw(map[string]any{"kind": "quota80", "data": map[string]string{"profile": "X"}}), nil)
	if body != "80% of the data limit of “X” is used" {
		t.Fatalf("%q", body)
	}
	if _, body = s.notification(raw(map[string]any{"kind": "unknown", "data": map[string]string{"profile": "X"}}), nil); body != "" {
		t.Fatalf("unknown kind: %q", body)
	}
}
