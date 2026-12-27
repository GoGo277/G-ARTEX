package agent

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Deterministic impact judges for two injection classes that neither SQLi nor
// any other judge in this package covers: a query operator standing in for a
// value (NoSQL injection) and a CRLF sequence that opens a header of its own
// (CRLF injection / HTTP response splitting / header injection). Both turn on
// a value only the attacker chose showing up where it should not: a new
// header in the answer for CRLF, a bypass with no right value for NoSQLi.

const (
	impactClassNoSQLi = "nosqli"
	impactClassCRLF   = "crlf_injection"
)

var (
	impactNoSQLiRe = regexp.MustCompile(` nosql injection | no sql injection | nosqli | mongo\w* injection | operator injection | cwe 0*943 `)
	impactCRLFRe   = regexp.MustCompile(` crlf injection | http response splitting | response splitting | header injection | newline injection | cwe 0*93 `)
	// A header injection claim that names the host header, or password reset
	// poisoning through it, is host_header_injection's claim, not this one.
	impactNotCRLFRe = regexp.MustCompile(` host header | password reset `)

	// impactNoSQLOperatorRe matches a MongoDB-style query operator sent as a
	// JSON object key ("$ne": ...) or a bracket-encoded form field
	// (field[$ne]=...), in place of the scalar value a check normally takes.
	// Operator names are lowercase in MongoDB's own syntax.
	impactNoSQLOperatorRe = regexp.MustCompile(`["\[]\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|or|and|nor|not|all|elemMatch|mod|size|type)["\]]`)

	// impactCRLFPayloadRe finds a CRLF sequence - raw, percent-encoded, or
	// backslash-escaped, the three forms a request value can carry it in once
	// decoded - immediately followed by the header name and value an attacker
	// chose to have the target emit.
	impactCRLFPayloadRe = regexp.MustCompile(`(?i)(?:\r\n|%0d%0a|\\r\\n)\s*([A-Za-z][A-Za-z0-9-]{1,38}):\s*([^\r\n&"'<>]{1,100})`)
)

// hasNoSQLOperator reports an operator in raw request text, trying it both as
// recorded and percent-decoded: a bracket field such as password[$ne]=1 can
// reach the body either way depending on what sent it.
func hasNoSQLOperator(raw string) bool {
	if impactNoSQLOperatorRe.MatchString(raw) {
		return true
	}
	decoded, err := url.QueryUnescape(raw)
	return err == nil && impactNoSQLOperatorRe.MatchString(decoded)
}

// judgeNoSQLi reports a request that sends a query operator ($ne, $gt,
// $regex, ...) in place of a scalar value and succeeds, next to a baseline on
// the same route that a plain value did not get through. Turning a field into
// an operator changes which key is present, not just its value (an object
// replaces a string), so this does not use impactCase's single-value diff:
// instead the baseline only needs to fail where the operator succeeded.
func judgeNoSQLi(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("NoSQL injection")
	}
	var operatorProofs []citedExchange
	for _, p := range proofs {
		if hasNoSQLOperator(p.URL) || hasNoSQLOperator(string(p.Body)) {
			operatorProofs = append(operatorProofs, p)
		}
	}
	if len(operatorProofs) == 0 {
		return impactVerdict{doubt: "no cited proof sends a query operator ($ne, $gt, $regex, ...) as a JSON key or a bracket-encoded field in place of a scalar value. Cite one, next to a baseline on the same route that a plain value does not get past."}
	}
	denied := func(x citedExchange) bool { return !x.succeeded() || x.denies() || x.empty() }
	for _, p := range operatorProofs {
		if denied(p) {
			continue
		}
		if slices.ContainsFunc(cited, func(b citedExchange) bool { return b.role == "baseline" && b.path() == p.path() && denied(b) }) {
			return impactVerdict{shown: true}
		}
	}
	if every(operatorProofs, denied) {
		return impactVerdict{refuse: "NoSQL injection is claimed, but the target refused, or answered with nothing, every cited request that sent an operator in place of a value."}
	}
	return impactVerdict{doubt: "a proof sends an operator ($ne, $gt, $regex, ...) and the target answers it, but no baseline on the same route, using a plain value, is cited to show the target refused that one. Cite it, or a response body that itself proves the bypass, such as another account's data."}
}

// requestValues returns the request-side text a CRLF payload could hide in:
// the URL, the body, and every header value.
func requestValues(x citedExchange) []string {
	values := make([]string, 0, len(x.Headers)+2)
	values = append(values, x.URL, string(x.Body))
	for _, h := range x.Headers {
		values = append(values, h.Value)
	}
	return values
}

// decoded percent-unescapes s on a best-effort basis, a raw value unchanged
// when it holds nothing of the form %XX.
func decoded(s string) string {
	if out, err := url.QueryUnescape(s); err == nil {
		return out
	}
	return s
}

// crlfPayload returns the header name and value a request's own CRLF payload
// names, the first one found, percent-decoded since the colon and the value
// that follows a %0d%0a form of the sequence are themselves still encoded.
// "" when none of its values carries one.
func crlfPayload(x citedExchange) (name, value string, ok bool) {
	for _, v := range requestValues(x) {
		if m := impactCRLFPayloadRe.FindStringSubmatch(v); m != nil {
			return strings.TrimSpace(decoded(m[1])), strings.TrimSpace(decoded(m[2])), true
		}
	}
	return "", "", false
}

// judgeCRLFInjection reports a proof whose own CRLF payload names a header
// and value that then appear, verbatim, among the answer's headers: nothing
// else could put exactly that name and value there. A payload that named a
// header the answer never grew refuses the claim outright, since the proof's
// own test failed by its own terms.
func judgeCRLFInjection(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("CRLF injection")
	}
	named := false
	for _, x := range proofs {
		name, value, ok := crlfPayload(x)
		if !ok {
			continue
		}
		named = true
		if strings.EqualFold(x.header(name), value) {
			return impactVerdict{shown: true}
		}
	}
	if named {
		return impactVerdict{refuse: "CRLF injection is claimed, but the header the proof's own payload names never appears in its answer."}
	}
	return impactVerdict{doubt: "no cited proof carries a CRLF sequence (raw, \\r\\n, or %0d%0a) that names its own header and value, with that exact header then missing from the answer. Cite one that does, or bind the finding to the raw response bytes instead of the parsed exchange if a compliant client strips the split before it is recorded."}
}
