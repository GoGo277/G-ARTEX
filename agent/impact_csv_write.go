package agent

import (
	"regexp"
	"strings"
)

// Deterministic impact judges for two classes that share no mechanism, kept
// in one file only to avoid a file per class: a formula an export hands
// straight to a spreadsheet (CSV/formula injection), and a traversal sequence
// that lets a write land outside the directory it was meant for (zip slip,
// arbitrary file write, a path traversal that writes, overwrites or
// deletes). Both need a second place the planted value shows up again, since
// the first answer alone - a success status, a politely echoed filename -
// proves nothing about what a spreadsheet or the filesystem later did with it.

const (
	impactClassCSV       = "csv_injection"
	impactClassFileWrite = "file_write_traversal"
)

var (
	impactCSVClassRe = regexp.MustCompile(` csv injection | csv code injection | formula injection | spreadsheet injection | cwe 0*1236 `)
	// A content type or a downloaded filename that a spreadsheet opens.
	impactSpreadsheetTypeRe = regexp.MustCompile(`(?i)\bcsv\b|ms-excel|spreadsheetml|opendocument\.spreadsheet|tab-separated`)
	impactSpreadsheetNameRe = regexp.MustCompile(`(?i)filename\*?\s*=[^;]*\.(?:csv|xls|xlsx|ods|tsv)\b`)
	// A value shaped like the formula and DDE payloads this bug is reported
	// with: a leading trigger character, then a call, a pipe into a command,
	// or one of the functions that read another sheet, a URL or the network.
	impactFormulaPayloadRe = regexp.MustCompile(`[=+@-](?:\w+\([^()]{0,80}\)|\w*\|[^|,;\r\n"]{1,80}|HYPERLINK\([^)]{0,80}\)|IMPORTXML\([^)]{0,80}\)|IMPORTDATA\([^)]{0,80}\)|IMPORTRANGE\([^)]{0,80}\)|WEBSERVICE\([^)]{0,80}\))`)

	impactFileWriteRe = regexp.MustCompile(` zip slip | arbitrary file writ\w* | arbitrary file delet\w* | arbitrary file overwrit\w* | file upload path traversal | path traversal writ\w*(?: a)? file | path traversal delet\w* files? | path traversal overwrit\w* `)
	// A traversal sequence: literal dots, a literal or percent-encoded slash
	// in either order of encoding, in either direction of slash.
	impactTraversalRe = regexp.MustCompile(`(?i)\.\.(?:[/\\]|%2f|%5c)|%2e%2e(?:%2f|%5c|/|\\)`)
	// The longest run of this shape in a request body is taken as the marker a
	// write planted, long enough that it is not a coincidence if it reappears.
	impactMarkerTokenRe = regexp.MustCompile(`[A-Za-z0-9_-]{10,64}`)
)

// looksLikeSpreadsheetExport reports an answer a browser or a user hands to a
// spreadsheet program: by its own Content-Type, or by the filename a
// Content-Disposition download gives it.
func (x citedExchange) looksLikeSpreadsheetExport() bool {
	return impactSpreadsheetTypeRe.MatchString(x.header("Content-Type")) || impactSpreadsheetNameRe.MatchString(x.header("Content-Disposition"))
}

// sentFormulaPayload returns the first value in the request that is shaped
// like a formula or DDE payload, "" when none is.
func (x citedExchange) sentFormulaPayload() string {
	for _, v := range []string{x.URL, string(x.Body)} {
		if m := impactFormulaPayloadRe.FindString(v); m != "" {
			return m
		}
	}
	return ""
}

// formulaLandsUnescaped reports the payload appearing in body right after a
// field or record delimiter, or at its very start - a CSV quote in between
// does not defend against it, since Excel still reads the quoted field's own
// first character as a formula trigger; only a defusing character placed
// before the trigger (a leading apostrophe, commonly) does.
func formulaLandsUnescaped(body, payload string) bool {
	for offset := 0; ; {
		i := strings.Index(body[offset:], payload)
		if i < 0 {
			return false
		}
		pos := offset + i
		if pos > 0 && body[pos-1] == '"' {
			pos--
		}
		if pos == 0 || strings.ContainsRune(",;\t\n\r", rune(body[pos-1])) {
			return true
		}
		offset += i + 1
	}
}

// judgeCSVInjection reports a proof whose own answer is a spreadsheet export
// and whose own request sent the formula that export carries, unescaped, at
// the start of a field: nothing else could have put a value shaped exactly
// like that there.
func judgeCSVInjection(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("CSV injection")
	}
	exported := false
	for _, p := range proofs {
		if !p.looksLikeSpreadsheetExport() {
			continue
		}
		exported = true
		if payload := p.sentFormulaPayload(); payload != "" && formulaLandsUnescaped(string(p.Answer.Body), payload) {
			return impactVerdict{shown: true}
		}
	}
	if !exported {
		return impactVerdict{doubt: "no cited proof's answer is itself a spreadsheet export - a Content-Type of csv/ms-excel/spreadsheetml/opendocument.spreadsheet, or a Content-Disposition filename ending .csv/.xls/.xlsx/.ods/.tsv. Without that, nobody ever opens the body in a spreadsheet."}
	}
	return impactVerdict{refuse: "CSV injection is claimed on an answer that exports as a spreadsheet, but no cited proof's own request sends a value shaped like a formula or DDE payload (a leading =, +, -, or @ before a call, a pipe, or HYPERLINK/IMPORTXML/IMPORTDATA/IMPORTRANGE/WEBSERVICE) that then lands unescaped at the start of a field in that export."}
}

// requestTraversal reports a traversal sequence in some value of the request.
func (x citedExchange) requestTraversal() bool {
	return impactTraversalRe.MatchString(x.URL) || impactTraversalRe.MatchString(string(x.Body))
}

// writtenMarker returns the longest token-shaped run in body, the mark a
// proof's write is read back by. "" when the body holds nothing that long.
func writtenMarker(body string) string {
	best := ""
	for _, m := range impactMarkerTokenRe.FindAllString(body, 20) {
		if len(m) > len(best) {
			best = m
		}
	}
	return best
}

// judgeFileWriteTraversal reports a request that both carries a traversal
// sequence and writes a marker long enough not to be a coincidence, with a
// second, distinct cited exchange whose answer then holds that marker: the
// one way to show a write outside the exchange's own route, not just an
// upload endpoint that answered 200 and echoed the name it was given.
func judgeFileWriteTraversal(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("writing a file outside the intended directory")
	}
	type candidate struct {
		index  int
		marker string
	}
	_, isProof := impactProofMask(cited)
	var writers []candidate
	for i, x := range cited {
		if !isProof[i] || !x.requestTraversal() || !(x.succeeded() || x.redirects()) {
			continue
		}
		if m := writtenMarker(string(x.Body)); m != "" {
			writers = append(writers, candidate{i, m})
		}
	}
	for _, w := range writers {
		for j, other := range cited {
			if j == w.index || !other.succeeded() || other.empty() {
				continue
			}
			if strings.Contains(string(other.Answer.Body), w.marker) {
				return impactVerdict{shown: true}
			}
		}
	}
	if len(writers) > 0 {
		return impactVerdict{refuse: "writing outside the intended directory is claimed, but no other cited exchange's answer holds the marker the proof's own write sent."}
	}
	return impactVerdict{doubt: "no cited proof's request both carries a traversal sequence (../, ..\\, or its percent-encoded form) and writes a marker (10 or more letters, digits, - or _ of its own content) that a second, distinct exchange's answer could then be shown to hold."}
}
