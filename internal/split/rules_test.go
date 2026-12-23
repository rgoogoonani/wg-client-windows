package split

import (
	"net/netip"
	"testing"
	"time"

	"github.com/rgoogoonani/wg-client-windows/internal/store"
)

func TestPrefixSet(t *testing.T) {
	s := NewPrefixSet([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("2a01:5ec0::/29"),
	})
	for a, want := range map[string]bool{
		"10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false, "192.168.1.77": true,
		"192.168.2.1": false, "255.255.255.255": true, "9.255.255.255": false,
		"2a01:5ec0::1": true, "2a01:5ec8::1": false, "::ffff:10.2.3.4": true,
	} {
		if got := s.Contains(netip.MustParseAddr(a)); got != want {
			t.Errorf("Contains(%s) = %v", a, got)
		}
	}
	ir := IranBundled()
	if ir.Len() < 1000 {
		t.Fatalf("bundled Iran list has %d ranges", ir.Len())
	}
	if !ir.Contains(netip.MustParseAddr("2.144.0.1")) || ir.Contains(netip.MustParseAddr("8.8.8.8")) || ir.Contains(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("Iran list lookups are wrong")
	}
}

func TestRulesDecide(t *testing.T) {
	game := AppFromPath(10, `C:\Games\Valorant\VALORANT-Win64-Shipping.exe`)
	discord := AppFromPath(11, `C:\Users\u\AppData\Local\Discord\app-1.0\Discord.exe`)
	chrome := AppFromPath(12, `C:\Program Files\Google\Chrome\Application\chrome.exe`)
	apps := []store.AppRule{
		{Kind: "name", Value: "discord.exe"},
		{Kind: "folder", Value: `C:\Games\`},
		{Kind: "exe", Value: `c:\tools\x.exe`},
	}
	inc := &Rules{Mode: store.SplitInclude, Apps: apps, SelfPID: 99}
	dst := netip.MustParseAddr("142.250.1.1")
	var learned DomainSet
	if inc.Decide(game, true, dst, &learned) != RouteVPN || inc.Decide(discord, true, dst, &learned) != RouteVPN {
		t.Fatal("selected apps should use the VPN")
	}
	if inc.Decide(chrome, true, dst, &learned) != RouteDirect || inc.Decide(App{}, false, dst, &learned) != RouteDirect {
		t.Fatal("other apps should go direct in include mode")
	}
	if inc.Decide(AppFromPath(1, `C:\Tools\X.exe`), true, dst, &learned) != RouteVPN {
		t.Fatal("exe rule should match case-insensitively")
	}
	if inc.Decide(AppFromPath(1, `C:\GamesOther\a.exe`), true, dst, &learned) != RouteDirect {
		t.Fatal("folder rule must not match a sibling folder")
	}
	if inc.Decide(App{PID: 99, Name: "wgclient.exe"}, true, dst, &learned) != RouteDirect {
		t.Fatal("the service itself must never loop through the VPN")
	}
	exc := &Rules{Mode: store.SplitExclude, Apps: apps}
	if exc.Decide(game, true, dst, &learned) != RouteDirect || exc.Decide(chrome, true, dst, &learned) != RouteVPN || exc.Decide(App{}, false, dst, &learned) != RouteVPN {
		t.Fatal("exclude mode")
	}
	off := &Rules{Mode: store.SplitOff, Iran: IranBundled(), IranDomains: true}
	if off.Decide(chrome, true, netip.MustParseAddr("2.144.0.1"), &learned) != RouteDirect || off.Decide(chrome, true, dst, &learned) != RouteVPN {
		t.Fatal("Iranian ranges should bypass the VPN")
	}
	learned.Add(dst, 0)
	if off.Decide(chrome, true, dst, &learned) != RouteDirect {
		t.Fatal("addresses of .ir domains should bypass the VPN")
	}
	learned.mu.Lock()
	learned.addr[dst.Unmap()] = time.Now().Add(-time.Second)
	learned.mu.Unlock()
	if off.Decide(chrome, true, dst, &learned) != RouteVPN {
		t.Fatal("expired entries must not bypass")
	}
}

// Programs that update themselves move to a new folder each time; a rule
// for the old one keeps working.
func TestRulesFollowUpdates(t *testing.T) {
	const store1 = `C:\Program Files\WindowsApps\Some.Game_1.2.3.0_x64__8wekyb3d8bbwe\Game.exe`
	r := &Rules{Mode: store.SplitInclude, Apps: []store.AppRule{
		{Kind: "exe", Value: `C:\Users\u\AppData\Local\Discord\app-1.0.9200\Discord.exe`},
		{Kind: "exe", Value: store1},
		{Kind: "folder", Value: `C:\Users\u\AppData\Local\Slack\app-4.40.128`},
	}}
	for path, want := range map[string]bool{
		`C:\Users\u\AppData\Local\Discord\app-1.0.9200\Discord.exe`:    true,
		`C:\Users\u\AppData\Local\Discord\app-1.0.9211\Discord.exe`:    true,
		`C:\Users\u\AppData\Local\Discord\app-1.0.9211\Other.exe`:      false,
		`C:\Users\u\AppData\Local\DiscordPTB\app-1.0.9211\Discord.exe`: false,
		store1: true,
		`C:\Program Files\WindowsApps\Some.Game_1.10.0.0_x64__8wekyb3d8bbwe\Game.exe`:      true,
		`C:\Program Files\WindowsApps\Some.OtherGame_1.10.0.0_x64__8wekyb3d8bbwe\Game.exe`: false,
		`C:\Users\u\AppData\Local\Slack\app-4.41.0\resources\helper.exe`:                   true,
		`C:\Users\u\AppData\Local\Slack\update.exe`:                                        false,
	} {
		if got := r.Matches(AppFromPath(1, path)); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

// A config that carries only some networks: the rest must not disappear
// into the tunnel.
func TestRulesReach(t *testing.T) {
	reach := NewPrefixSet([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	r := &Rules{Mode: store.SplitOff, Reach: func() *PrefixSet { return reach }}
	if got := r.Decide(App{}, false, netip.MustParseAddr("10.1.2.3"), nil); got != RouteVPN {
		t.Errorf("inside: %v", got)
	}
	if got := r.Decide(App{}, false, netip.MustParseAddr("8.8.8.8"), nil); got != RouteDirect {
		t.Errorf("outside: %v", got)
	}
	reach = nil
	if got := r.Decide(App{}, false, netip.MustParseAddr("8.8.8.8"), nil); got != RouteVPN {
		t.Errorf("no limit: %v", got)
	}
}
