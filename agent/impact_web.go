package agent

import (
	"regexp"
	"strconv"
	"strings"
)

// Deterministic impact judges for two bug-bounty classes that are reported far
// more often than they are exploitable: clickjacking and CSRF. Both are judged
// from what browsers do with the recorded headers, so no model has to look.

const (
	impactClassClickjacking = "clickjacking"
	impactClassCSRF         = "csrf"
)

var (
	impactClickjackRe = regexp.MustCompile(` clickjacking | click jacking | ui redress\w* | x frame options | frame ancestors | cwe 0*1021 `)
	impactCSRFRe      = regexp.MustCompile(` csrf | xsrf | cross site request forgery | cwe 0*352 `)

	// A page a user can act on: a form or a button. A frameable page without one
	// gives the attacker nothing to make the victim click.
	impactActionableRe = regexp.MustCompile(`(?i)<form\b|<button\b|<input[^>]+type\s*=\s*["']?(?:submit|button)`)
	// Names of a request token, in a header, a parameter or a JSON key.
	impactCSRFTokenRe = regexp.MustCompile(`(?i)(?:csrf|xsrf|authenticity[_-]?token|anti[_-]?forgery|__requestverificationtoken|_token\b)`)
	impactHTMLTypeRe  = regexp.MustCompile(`(?i)\b(?:text/html|application/xhtml)`)
)

// answerHeaders returns every value of a response header, in order.
func (x citedExchange) answerHeaders(name string) []string {
	var out []string
	for _, h := range x.Answer.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			out = append(out, strings.TrimSpace(h.Value))
		}
	}
	return out
}

// framePolicy reports whether the answer stops other sites from framing it.
// A CSP frame-ancestors directive overrides X-Frame-Options, as in browsers.
// The obsolete ALLOW-FROM value is ignored by current browsers and protects
// nothing.
func (x citedExchange) framePolicy() (protected bool, via string) {
	for _, csp := range x.answerHeaders("Content-Security-Policy") {
		for _, directive := range strings.Split(csp, ";") {
			f := strings.Fields(strings.ToLower(strings.TrimSpace(directive)))
			if len(f) == 0 || f[0] != "frame-ancestors" {
				continue
			}
			for _, src := range f[1:] {
				if src == "*" {
					return false, "CSP frame-ancestors allows any site"
				}
			}
			return true, "CSP frame-ancestors"
		}
	}
	for _, v := range x.answerHeaders("X-Frame-Options") {
		switch strings.ToUpper(strings.TrimSpace(strings.SplitN(v, ",", 2)[0])) {
		case "DENY", "SAMEORIGIN":
			return true, "X-Frame-Options " + strings.ToUpper(strings.TrimSpace(v))
		}
	}
	return false, ""
}

// judgeClickjacking refuses a claim that the cited page can be framed when it
// sends a working frame policy, and doubts it when the page cannot be acted on.
// It accepts a frameable HTML page with a form or button, which is what a
// clickjacking report has to show. Whether that action matters (an account
// change, not a search box) is left to the report.
func judgeClickjacking(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "clickjacking is claimed, and no proof exchange is cited. Cite the answer of the page that can be framed."}
	}
	var doubt, refuse string
	for _, x := range proofs {
		if protected, via := x.framePolicy(); protected {
			if refuse == "" {
				refuse = x.ID + " sends " + via + ", so current browsers refuse to frame it."
			}
			continue
		}
		ct := x.header("Content-Type")
		switch {
		case x.redirects():
			if doubt == "" {
				doubt = x.ID + " is a redirect; a browser follows it, and the page it leads to is the one that has to be frameable."
			}
		case !x.succeeded() || x.empty():
			if doubt == "" {
				doubt = x.ID + " is not a 2xx answer with a body, so there is no page to frame."
			}
		case ct != "" && !impactHTMLTypeRe.MatchString(ct):
			if doubt == "" {
				doubt = x.ID + " is " + ct + ", not a page a user can click on."
			}
		case !impactActionableRe.Match(x.Answer.Body):
			if doubt == "" {
				doubt = x.ID + " can be framed, but holds no form or button, so there is no action to make a victim click. Cite a page with a state-changing action."
			}
		default:
			return impactVerdict{}
		}
	}
	if doubt != "" {
		return impactVerdict{doubt: doubt}
	}
	if refuse != "" {
		return impactVerdict{refuse: refuse + " A frameable page has to be cited."}
	}
	return impactVerdict{}
}

// carriesCSRFToken reports whether the request names an anti-forgery token in a
// header, the URL or the body.
func (x citedExchange) carriesCSRFToken() bool {
	for _, h := range x.Headers {
		if impactCSRFTokenRe.MatchString(h.Name) {
			return true
		}
	}
	return impactCSRFTokenRe.MatchString(x.URL) || impactCSRFTokenRe.Match(x.Body)
}

// judgeCSRF judges a cross-site request forgery claim from the request a
// browser would have to send for the victim. It refuses a request that cannot
// ride ambient credentials (only a bearer header), or that the target rejected;
// doubts one that carries an anti-forgery token, a JSON body that needs a CORS
// preflight, a read-only method, or no visible session; and accepts a
// cookie-authenticated state-changing request the target accepted, with no
// token that could be what the target checks.
func judgeCSRF(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "CSRF is claimed, and no proof exchange is cited. Cite the state-changing request the target accepted."}
	}
	const need = " The finding needs a state-changing request, sent with the victim's cookie, that the target accepted without a token only the victim's page holds."
	// A cited request without a token that the target accepted outweighs a
	// token on another one: the token is then not what the target checks.
	// A JSON body is likewise outweighed by an accepted request that a plain
	// cross-site form can send.
	tokenless, formAccepted := false, false
	for _, x := range proofs {
		changes := x.Method != "GET" && x.Method != "HEAD" && x.Method != "OPTIONS"
		if !changes || x.Answer.Status >= 400 || x.reqHeader("Cookie") == "" {
			continue
		}
		if !x.carriesCSRFToken() {
			tokenless = true
		}
		if ct := strings.ToLower(x.reqHeader("Content-Type")); !strings.Contains(ct, "json") {
			formAccepted = true
		}
	}
	var doubt, refuse string
	for _, x := range proofs {
		cookie := x.reqHeader("Cookie") != ""
		bearer := x.reqHeader("Authorization") != ""
		ct := strings.ToLower(x.reqHeader("Content-Type"))
		switch {
		case x.Answer.Status >= 400:
			if refuse == "" {
				refuse = x.ID + " was refused by the target (status " + strconv.Itoa(x.Answer.Status) + ")." + need
			}
		case bearer && !cookie:
			if refuse == "" {
				refuse = x.ID + " authenticates with an Authorization header and no cookie; a browser does not attach that header to a request another site causes." + need
			}
		case x.Method == "GET" || x.Method == "HEAD" || x.Method == "OPTIONS":
			if doubt == "" {
				doubt = x.ID + " is a " + x.Method + " request; it is CSRF only when it changes state. Cite the state change it caused."
			}
		case !cookie:
			if doubt == "" {
				doubt = x.ID + " carries no cookie in the recording, so the credential that a victim's browser would add is not shown." + need
			}
		case x.carriesCSRFToken() && !tokenless:
			if doubt == "" {
				doubt = x.ID + " carries an anti-forgery token. Cite the same request without it, or with another user's, that the target accepted."
			}
		case strings.Contains(ct, "json") && !formAccepted:
			if doubt == "" {
				doubt = x.ID + " has a JSON body, which a cross-site form cannot send without a CORS preflight. Show that the target also accepts it as text/plain or a form."
			}
		default:
			return impactVerdict{}
		}
	}
	if doubt != "" {
		return impactVerdict{doubt: doubt}
	}
	if refuse != "" {
		return impactVerdict{refuse: refuse}
	}
	return impactVerdict{}
}
