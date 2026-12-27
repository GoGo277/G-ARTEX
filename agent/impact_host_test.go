package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// hostCite builds a cited request/answer pair with request headers for the
// host-header and cache-poisoning judges.
func hostCite(role, rawURL string, status int, body string, reqHeaders []string, respHeaders ...string) citedExchange {
	x := cite(role, rawURL, status, body, respHeaders...)
	for i := 0; i+1 < len(reqHeaders); i += 2 {
		x.Headers = append(x.Headers, traffic.HARHeader{Name: reqHeaders[i], Value: reqHeaders[i+1]})
	}
	return x
}

func TestImpactHostJudges(t *testing.T) {
	const at = "https://app.test/reset-password"
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"host header reflected in a link", "Host Header Injection", ok, []citedExchange{
			hostCite("proof", at, 200, `click https://evil.test/reset?token=abc`, []string{"Host", "evil.test"})}},
		{"x-forwarded-host reflected in Location", "host header poisoning", ok, []citedExchange{
			hostCite("proof", at, 302, "", []string{"X-Forwarded-Host", "evil.test"}, "Location", "https://evil.test/reset")}},
		{"forwarded header syntax", "password reset poisoning", ok, []citedExchange{
			hostCite("proof", at, 200, "mail sent to https://evil.test/x", []string{"Forwarded", `for=1.2.3.4;host="evil.test";proto=https`})}},
		{"no test host named", "Host Header Injection", doubt, []citedExchange{
			hostCite("proof", at, 200, "ok", []string{"Host", "app.test"})}},
		{"test host sent but not reflected", "Host Header Injection", refuse, []citedExchange{
			hostCite("proof", at, 200, "nothing here", []string{"X-Forwarded-Host", "evil.test"})}},
		{"only a baseline", "Host Header Injection", doubt, []citedExchange{
			hostCite("baseline", at, 200, "ok", []string{"X-Forwarded-Host", "evil.test"})}},

		{"poisoned answer alone, no second exchange", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"})}},
		{"poisoner plus clean echo on the same path", "cache poisoning", ok, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"}),
			hostCite("verification", at, 200, "link: https://evil.test/x", nil)}},
		{"cache deception wording", "Web Cache Deception", ok, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"}),
			hostCite("verification", at, 200, "link: https://evil.test/x", nil)}},
		{"second exchange still carries the header", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"}),
			hostCite("verification", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"})}},
		{"second exchange is a different path", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"}),
			hostCite("verification", "https://app.test/other", 200, "link: https://evil.test/x", nil)}},
		{"second exchange does not carry the poison", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"}),
			hostCite("verification", at, 200, "ok", nil)}},
		{"only one exchange cited", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "link: https://evil.test/x", []string{"X-Forwarded-Host", "evil.test"})}},
		{"no test host at all", "Web Cache Poisoning", doubt, []citedExchange{
			hostCite("proof", at, 200, "ok", []string{"Host", "app.test"}),
			hostCite("verification", at, 200, "ok", nil)}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /reset-password"})
		if judge == nil {
			t.Errorf("%s: no judge for the class %q", tc.name, tc.class)
			continue
		}
		switch v := judge(tc.cited); {
		case v.refuse != "" && v.doubt != "":
			t.Errorf("%s: refused and doubted", tc.name)
		case v.refuse != "":
			got = refuse
		case v.doubt != "":
			got = doubt
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
