package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// send builds a cited request with a method, request headers ("name", "value"
// pairs) and a body, for the CSRF cases.
func send(role, method string, status int, body string, reqBody string, headers ...string) citedExchange {
	x := cite(role, "https://app.test/account/email", status, body)
	x.Method = method
	x.Body = []byte(reqBody)
	for i := 0; i+1 < len(headers); i += 2 {
		x.Headers = append(x.Headers, traffic.HARHeader{Name: headers[i], Value: headers[i+1]})
	}
	return x
}

func TestImpactWebJudges(t *testing.T) {
	const at = "https://app.test/settings"
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	const page = `<html><form method=post action=/delete><button>Delete account</button></form></html>`
	cookie := []string{"Cookie", "sid=1"}
	form := []string{"Content-Type", "application/x-www-form-urlencoded"}
	with := func(parts ...[]string) []string {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"frameable page with a form", "Clickjacking", ok, []citedExchange{cite("proof", at, 200, page, "Content-Type", "text/html")}},
		{"claim made by the missing header", "Missing X-Frame-Options header", ok, []citedExchange{cite("proof", at, 200, page)}},
		{"x-frame-options deny", "Clickjacking", refuse, []citedExchange{cite("proof", at, 200, page, "X-Frame-Options", "DENY")}},
		{"x-frame-options sameorigin", "Clickjacking", refuse, []citedExchange{cite("proof", at, 200, page, "x-frame-options", "sameorigin")}},
		{"csp frame-ancestors none", "Clickjacking", refuse, []citedExchange{cite("proof", at, 200, page, "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")}},
		{"csp frame-ancestors self", "Clickjacking", refuse, []citedExchange{cite("proof", at, 200, page, "Content-Security-Policy", "frame-ancestors 'self' https://partner.test")}},
		{"csp wildcard beats x-frame-options", "Clickjacking", ok, []citedExchange{cite("proof", at, 200, page, "X-Frame-Options", "DENY", "Content-Security-Policy", "frame-ancestors *")}},
		{"allow-from protects nothing", "Clickjacking", ok, []citedExchange{cite("proof", at, 200, page, "X-Frame-Options", "ALLOW-FROM https://x.test")}},
		{"a csp without frame-ancestors", "Clickjacking", ok, []citedExchange{cite("proof", at, 200, page, "Content-Security-Policy", "default-src 'self'")}},
		{"frameable but nothing to click", "Clickjacking", doubt, []citedExchange{cite("proof", at, 200, "<html>hello</html>")}},
		{"json answer", "Clickjacking", doubt, []citedExchange{cite("proof", at, 200, page, "Content-Type", "application/json")}},
		{"redirect", "Clickjacking", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/login")}},
		{"not found", "Clickjacking", doubt, []citedExchange{cite("proof", at, 404, "no")}},
		{"only a baseline", "Clickjacking", doubt, []citedExchange{cite("baseline", at, 200, page)}},

		{"cookie form post accepted", "CSRF", ok, []citedExchange{send("proof", "POST", 200, "saved", "email=a@b.test", with(cookie, form)...)}},
		{"cross site request forgery by name", "Cross-Site Request Forgery", ok, []citedExchange{send("proof", "POST", 302, "", "email=a", with(cookie, form)...)}},
		{"bearer only", "CSRF", refuse, []citedExchange{send("proof", "POST", 200, "saved", "email=a", "Authorization", "Bearer t", "Content-Type", "application/x-www-form-urlencoded")}},
		{"target rejected it", "CSRF", refuse, []citedExchange{send("proof", "POST", 403, "bad token", "email=a", with(cookie, form)...)}},
		{"a read-only request", "CSRF", doubt, []citedExchange{send("proof", "GET", 200, "ok", "", cookie...)}},
		{"no credential shown", "CSRF", doubt, []citedExchange{send("proof", "POST", 200, "saved", "email=a", form...)}},
		{"token in the body, nothing without it", "CSRF", doubt, []citedExchange{send("proof", "POST", 200, "saved", "email=a&csrf_token=abc", with(cookie, form)...)}},
		{"token in a header, nothing without it", "CSRF", doubt, []citedExchange{send("proof", "PUT", 200, "saved", "{}", with(cookie, []string{"X-CSRF-Token", "abc", "Content-Type", "text/plain"})...)}},
		{"token outweighed by an accepted request without it", "CSRF", ok, []citedExchange{
			send("proof", "POST", 200, "saved", "email=a&csrf_token=abc", with(cookie, form)...),
			send("proof", "POST", 200, "saved", "email=a", with(cookie, form)...)}},
		{"json body only", "CSRF", doubt, []citedExchange{send("proof", "POST", 200, "saved", `{"email":"a"}`, with(cookie, []string{"Content-Type", "application/json"})...)}},
		{"json outweighed by an accepted form", "CSRF", ok, []citedExchange{
			send("proof", "POST", 200, "saved", `{"email":"a"}`, with(cookie, []string{"Content-Type", "application/json"})...),
			send("proof", "POST", 200, "saved", "email=a", with(cookie, form)...)}},
		{"only a baseline", "CSRF", doubt, []citedExchange{send("baseline", "POST", 200, "saved", "email=a", with(cookie, form)...)}},
		{"a get cannot outweigh a token", "CSRF", doubt, []citedExchange{
			send("proof", "POST", 200, "saved", "email=a&csrf_token=abc", with(cookie, form)...),
			send("proof", "GET", 200, "ok", "", cookie...)}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /account"})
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
	// A finding that names both classes is judged by neither.
	if impactJudge(db.RecordFindingInput{VulnClass: "Clickjacking and CSRF"}) != nil {
		t.Error("a finding of two classes was judged as one")
	}
}
