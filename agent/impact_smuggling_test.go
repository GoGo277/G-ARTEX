package agent

import "testing"

func smugglingCite(role string, status int, dev *smugglingDeviation) citedExchange {
	x := cite(role, "https://app.test/", status, "x")
	if dev != nil {
		x.ID = dev.followerExchangeID
	}
	x.smuggling = dev
	return x
}

func TestImpactSmugglingJudge(t *testing.T) {
	deviated := &smugglingDeviation{task: "7", followerExchangeID: "f-1", variant: "cl_te", baselineMatch: false, statusChanged: true, deviation: "follower status 200, baseline 404"}
	clean := &smugglingDeviation{task: "7", followerExchangeID: "f-2", variant: "te_cl", baselineMatch: true}

	tests := []struct {
		name string
		got  []citedExchange
		want string // "shown", "refuse" or "doubt"
	}{
		{"follower deviated from its own baseline", []citedExchange{smugglingCite("proof", 404, deviated)}, "shown"},
		{"one of several variants deviated", []citedExchange{smugglingCite("proof", 200, clean), smugglingCite("proof", 404, deviated)}, "shown"},
		{"registered but matched its own baseline every time", []citedExchange{smugglingCite("proof", 200, clean)}, "refuse"},
		{"proof cited but never registered by desync_probe", []citedExchange{smugglingCite("proof", 200, nil)}, "doubt"},
		{"only a baseline, no proof at all", []citedExchange{smugglingCite("baseline", 200, nil)}, "doubt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := judgeSmuggling(tt.got)
			switch tt.want {
			case "shown":
				if v.refuse != "" || v.doubt != "" {
					t.Fatalf("want shown (an empty verdict), got %+v", v)
				}
			case "refuse":
				if v.refuse == "" {
					t.Fatalf("want refuse, got %+v", v)
				}
			case "doubt":
				if v.doubt == "" {
					t.Fatalf("want doubt, got %+v", v)
				}
			}
		})
	}
}

func TestSmugglingRegistryFindAndDrop(t *testing.T) {
	d := &smugglingDeviation{task: "41", followerExchangeID: "f-41", baselineMatch: false}
	smugglingDeviations.add(d)
	if got := smugglingDeviations.find("41", "f-41"); got != d {
		t.Fatalf("find did not return the added entry: %+v", got)
	}
	if got := smugglingDeviations.find("41", "nonexistent"); got != nil {
		t.Fatalf("find should return nil for an unknown exchange, got %+v", got)
	}
	DropSmugglingDeviations(41)
	if got := smugglingDeviations.find("41", "f-41"); got != nil {
		t.Fatalf("find should return nil after DropSmugglingDeviations, got %+v", got)
	}
}
