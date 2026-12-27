package agent

import (
	"regexp"
	"strings"
)

// Deterministic impact judges for host-header injection and web cache
// poisoning/deception. Both turn on whether a value the request alone
// controls (the Host header or an X-Forwarded-* override) comes back
// somewhere it can do harm, and cache poisoning additionally needs a second,
// unrelated request to receive it back — the only way to show the cache, not
// just this one response, was poisoned.

const (
	impactClassHostHeader  = "host_header_injection"
	impactClassCachePoison = "cache_poisoning"
)

var (
	impactHostHeaderRe  = regexp.MustCompile(` host header injection | host header poisoning | host header attack | password reset poisoning `)
	impactCachePoisonRe = regexp.MustCompile(` (?:web )?cache poison\w* | cache deception `)

	// Headers a reverse proxy or application may trust for the externally
	// visible host instead of (or alongside) the connection's own Host.
	impactHostHeaderNames = []string{"Host", "X-Forwarded-Host", "X-Forwarded-Server", "X-Host", "X-HTTP-Host-Override", "Forwarded"}
)

// attackerHost returns the test host (see impactTestHostRe, the same
// convention opensRedirect uses) that one of the request's host-like headers
// names, and that header's name. "" when none of them name a recognizable
// test host — an unnamed header proves nothing here, because a real value
// could be anything the application already trusts.
func (x citedExchange) attackerHost() (host, header string) {
	for _, name := range impactHostHeaderNames {
		v := x.reqHeader(name)
		if name == "Forwarded" {
			if i := strings.Index(strings.ToLower(v), "host="); i >= 0 {
				v = strings.Trim(strings.SplitN(v[i+5:], ";", 2)[0], `" `)
			} else {
				continue
			}
		}
		if v == "" {
			continue
		}
		if h := exchangeHost(v); h == "" {
			if impactTestHostRe.MatchString(strings.ToLower(v)) {
				return strings.ToLower(v), name
			}
		} else if impactTestHostRe.MatchString(h) {
			return h, name
		}
	}
	return "", ""
}

// answered reports whether the server actually produced this answer: a 2xx
// body, or a redirect (a Location-header reflection is the classic host-
// header-injection sink, e.g. a password-reset link). A 4xx/5xx or an
// unmodified cache response (304) answers nothing this claim can stand on.
func (x citedExchange) answered() bool {
	return x.succeeded() || x.redirects()
}

// reflectsHost reports whether host appears, case-insensitively, in the
// answer's body or in a Location/Link/Content-Location header — the places a
// host override does harm (an absolute link, a redirect, a canonical URL).
func (x citedExchange) reflectsHost(host string) bool {
	if host == "" {
		return false
	}
	if bytes := strings.ToLower(string(x.Answer.Body)); strings.Contains(bytes, host) {
		return true
	}
	for _, name := range []string{"Location", "Link", "Content-Location"} {
		if strings.Contains(strings.ToLower(x.header(name)), host) {
			return true
		}
	}
	return false
}

// judgeHostHeaderInjection accepts a cited exchange whose Host-like header
// names a test host (impactTestHostRe) and whose answer reflects that same
// host back in a sink that matters (body, redirect, canonical link). It
// refuses when a test host was sent and never comes back anywhere, and
// doubts a claim with no recognizable test host to begin with, since a real
// header value proves nothing on its own.
func judgeHostHeaderInjection(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "host header injection is claimed, and no proof exchange is cited. Cite the answer whose Host-like header was reflected."}
	}
	named := false
	for _, x := range proofs {
		host, header := x.attackerHost()
		if host == "" {
			continue
		}
		named = true
		if x.answered() && x.reflectsHost(host) {
			return impactVerdict{}
		}
		_ = header
	}
	if named {
		return impactVerdict{refuse: "a test host was sent in a Host-like header, but it does not appear in the cited answer's body, redirect or canonical link, so nothing shows it was trusted."}
	}
	return impactVerdict{doubt: "no cited request names a recognizable test host (such as evil.test) in Host, X-Forwarded-Host or a similar header. Send one and cite the answer that reflects it back."}
}

// judgeCachePoisoning needs two things cited: an exchange that poisons (a
// test host in a Host-like header, reflected in its own answer — the same
// condition judgeHostHeaderInjection accepts) and a second exchange to the
// same path that carries none of the poisoning headers yet still shows the
// first one's host. The second exchange is what tells a cached, shared
// answer from a coincidence; without it, a single request only shows
// reflection, which is judged as host header injection, not proven cache
// impact.
func judgeCachePoisoning(cited []citedExchange) impactVerdict {
	if len(cited) < 2 {
		return impactVerdict{doubt: "web cache poisoning is claimed, and fewer than two exchanges are cited. Cite the poisoning request and a second, unrelated request that got the poisoned answer back." + impactCacheHowPair}
	}
	type candidate struct {
		index int
		host  string
	}
	var poisoners []candidate
	for i, x := range cited {
		if host, _ := x.attackerHost(); host != "" && x.answered() && x.reflectsHost(host) {
			poisoners = append(poisoners, candidate{i, host})
		}
	}
	if len(poisoners) == 0 {
		return impactVerdict{doubt: "no cited exchange both names a test host in a Host-like header and reflects it in its own answer; that is needed before a second request can show the cache served it back." + impactCacheHowPair}
	}
	for _, p := range poisoners {
		for j, other := range cited {
			if j == p.index || other.path() != cited[p.index].path() {
				continue
			}
			if host, _ := other.attackerHost(); host != "" {
				continue // still carries a poisoning header: not the clean request this needs
			}
			if other.answered() && other.reflectsHost(p.host) {
				return impactVerdict{}
			}
		}
	}
	return impactVerdict{doubt: "the poisoning answer is cited, but no second exchange to the same path, sent without a Host-like override, is cited showing " + poisoners[0].host + " coming back." + impactCacheHowPair}
}

const impactCacheHowPair = " A cache-poisoning finding needs the poisoning request and a plain, unrelated request to the same path that received the same poisoned content back."
