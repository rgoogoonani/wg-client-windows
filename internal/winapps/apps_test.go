package winapps

import "testing"

func TestMerge(t *testing.T) {
	running := []App{
		{Name: "Discord", Path: `C:\Users\me\AppData\Local\Discord\app-1\Discord.exe`, Running: true, Source: "running"},
		{Name: "svchost", Path: `C:\Windows\System32\svchost.exe`, Running: true, Source: "running"},
		{Name: "GreenPingClient", Path: `C:\Program Files\Green Ping Client\GreenPingClient.exe`, Running: true, Source: "running"},
	}
	start := []App{
		{Name: "Discord App", Path: `c:\users\me\appdata\local\discord\app-1\discord.exe`, Source: "start"},
		{Name: "Steam", Path: `C:\Program Files (x86)\Steam\steam.exe`, Source: "start"},
		{Name: "Uninstall Steam", Path: `C:\Program Files (x86)\Steam\uninstall.exe`, Source: "start"},
		{Name: "Readme", Path: `C:\Program Files (x86)\Steam\readme.txt`, Source: "start"},
	}
	got := merge(running, start, `C:\Program Files\Green Ping Client\GreenPingClient.exe`)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Name != "Discord App" || !got[0].Running || got[1].Name != "Steam" || got[1].Running {
		t.Fatalf("%+v", got)
	}
}
