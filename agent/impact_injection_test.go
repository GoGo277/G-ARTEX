package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// nosqlCite builds a cited exchange with a request body and path, for the
// NoSQL injection judge.
func nosqlCite(role, path string, status int, body, answerBody string) citedExchange {
	x := cite(role, "https://app.test"+path, status, answerBody)
	x.Body = []byte(body)
	return x
}

func TestImpactNoSQLiJudge(t *testing.T) {
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"operator bypass next to a refused plain login", "NoSQL injection", ok, []citedExchange{
			nosqlCite("baseline", "/login", 401, `{"username":"admin","password":"wrongguess"}`, `{"error":"invalid credentials"}`),
			nosqlCite("proof", "/login", 200, `{"username":"admin","password":{"$ne":null}}`, `{"token":"abc"}`)}},
		{"MongoDB wording", "MongoDB injection", ok, []citedExchange{
			nosqlCite("baseline", "/login", 401, `{"username":"admin","password":"wrongguess"}`, `{"error":"invalid credentials"}`),
			nosqlCite("proof", "/login", 200, `{"username":"admin","password":{"$ne":null}}`, `{"token":"abc"}`)}},
		{"bracket form field", "NoSQLi", ok, []citedExchange{
			nosqlCite("baseline", "/login", 403, "username=admin&password=wrongguess", "denied"),
			nosqlCite("proof", "/login", 200, "username=admin&password[$ne]=1", `{"token":"abc"}`)}},
		{"operator sent but target refused it too", "Operator injection", refuse, []citedExchange{
			nosqlCite("proof", "/login", 401, `{"username":"admin","password":{"$ne":null}}`, `{"error":"invalid credentials"}`)}},
		{"operator succeeded but no baseline cited", "NoSQL injection", doubt, []citedExchange{
			nosqlCite("proof", "/login", 200, `{"username":"admin","password":{"$ne":null}}`, `{"token":"abc"}`)}},
		{"no operator in any cited request", "NoSQL injection", doubt, []citedExchange{
			nosqlCite("baseline", "/login", 401, `{"username":"admin","password":"wrongguess"}`, "denied"),
			nosqlCite("proof", "/login", 200, `{"username":"admin","password":"admin"}`, `{"token":"abc"}`)}},
		{"baseline on a different route does not count", "NoSQL injection", doubt, []citedExchange{
			nosqlCite("baseline", "/other", 401, `{"a":"wrongguess"}`, "denied"),
			nosqlCite("proof", "/login", 200, `{"username":"admin","password":{"$ne":null}}`, `{"token":"abc"}`)}},
		{"only a baseline, no proof", "NoSQL injection", doubt, []citedExchange{
			nosqlCite("baseline", "/login", 401, `{"username":"admin","password":{"$ne":null}}`, "denied")}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "login bypass"})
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

func TestImpactCRLFJudge(t *testing.T) {
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	const at = "https://app.test/redirect?next=x"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"raw CRLF, header echoed", "CRLF injection", ok, []citedExchange{
			cite("proof", "https://app.test/redirect?next=x\r\nX-Injected-Test: abcd1234", 200, "ok",
				"X-Injected-Test", "abcd1234")}},
		{"percent-encoded CRLF, header echoed", "HTTP response splitting", ok, []citedExchange{
			cite("proof", "https://app.test/redirect?next=x%0d%0aX-Injected-Test:%20abcd1234", 200, "ok",
				"X-Injected-Test", "abcd1234")}},
		{"header injection wording", "Header injection", ok, []citedExchange{
			cite("proof", at+`\r\nX-Injected-Test: abcd1234`, 200, "ok",
				"X-Injected-Test", "abcd1234")}},
		{"payload named but header never appears", "CRLF injection", refuse, []citedExchange{
			cite("proof", "https://app.test/redirect?next=x\r\nX-Injected-Test: abcd1234", 200, "ok")}},
		{"no CRLF payload at all", "CRLF injection", doubt, []citedExchange{
			cite("proof", at, 200, "ok")}},
		{"only a baseline", "CRLF injection", doubt, []citedExchange{
			cite("baseline", "https://app.test/redirect?next=x\r\nX-Injected-Test: abcd1234", 200, "ok", "X-Injected-Test", "abcd1234")}},
		{"host header injection wording stays its own class", "Host header injection", doubt, []citedExchange{
			cite("proof", "https://app.test/reset", 200, "ok", "req:Host", "app.test")}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /redirect"})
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
