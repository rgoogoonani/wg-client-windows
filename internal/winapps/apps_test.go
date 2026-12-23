package winapps

import "testing"

func TestMerge(t *testing.T) {
	running := []App{
		{Name: "Discord", Path: `C:\Users\me\AppData\Local\Discord\app-1\Discord.exe`, Running: true, Source: "running"},
		{Name: "svchost", Path: `C:\Windows\System32\svchost.exe`, Running: true, Source: "running"},
		{Name: "GreenPingClient", Path: `C:\Program Files\Green Ping Client\GreenPingClient.exe`, Running: true, Source: "running"},
	}
	games := []App{
		{Name: "Counter-Strike 2", Path: `D:\Steam\steamapps\common\CS`, Folder: true, Source: "steam"},
		{Name: "Dota 2", Path: `D:\Steam\steamapps\common\dota`, Folder: true, Source: "steam"},
	}
	running = append(running, App{Name: "cs2", Path: `D:\steam\steamapps\common\cs\bin\cs2.exe`, Running: true, Source: "running"})
	start := []App{
		{Name: "Discord App", Path: `c:\users\me\appdata\local\discord\app-1\discord.exe`, Source: "start"},
		{Name: "Steam", Path: `C:\Program Files (x86)\Steam\steam.exe`, Source: "start"},
		{Name: "Uninstall Steam", Path: `C:\Program Files (x86)\Steam\uninstall.exe`, Source: "start"},
		{Name: "Readme", Path: `C:\Program Files (x86)\Steam\readme.txt`, Source: "start"},
	}
	got := merge(games, running, start, `C:\Program Files\Green Ping Client\GreenPingClient.exe`)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	for i, want := range []struct {
		name    string
		running bool
	}{{"Counter-Strike 2", true}, {"Discord App", true}, {"Dota 2", false}, {"Steam", false}} {
		if got[i].Name != want.name || got[i].Running != want.running {
			t.Errorf("%d: %+v", i, got[i])
		}
	}
}
