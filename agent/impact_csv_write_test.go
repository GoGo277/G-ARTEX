package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func csvCite(role, body string, headers ...string) citedExchange {
	x := cite(role, "https://app.test/export?format=csv", 200, body, headers...)
	return x
}

func TestImpactCSVJudge(t *testing.T) {
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"formula lands at the start of the export", "CSV injection", ok, []citedExchange{
			post(csvCite("proof", "name,note\nalice,hello\nmallory,=cmd|'/c calc'!A1\n", "Content-Type", "text/csv"), `note=cmd|'/c calc'!A1`)}},
		{"HYPERLINK call, filename gives the type", "CSV code injection", ok, []citedExchange{
			post(csvCite("proof", "name,note\nmallory,=HYPERLINK(\"https://evil.test\",\"x\")\n", "Content-Disposition", `attachment; filename="export.xlsx"`), `note==HYPERLINK("https://evil.test","x")`)}},
		{"apostrophe defuses the formula", "formula injection", refuse, []citedExchange{
			post(csvCite("proof", "name,note\nmallory,'=cmd|'/c calc'!A1\n", "Content-Type", "text/csv"), `note==cmd|'/c calc'!A1`)}},
		{"not a spreadsheet export", "CSV injection", doubt, []citedExchange{
			post(csvCite("proof", `{"note":"=cmd|'/c calc'!A1"}`, "Content-Type", "application/json"), `note==cmd|'/c calc'!A1`)}},
		{"export confirmed but no formula payload sent", "CSV injection", refuse, []citedExchange{
			csvCite("proof", "name,note\nalice,hello\n", "Content-Type", "text/csv")}},
		{"only a baseline", "CSV injection", doubt, []citedExchange{
			csvCite("baseline", "name,note\nmallory,=cmd!A1\n", "Content-Type", "text/csv")}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /export"})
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

func writeCite(role, rawURL string, status int, body, answerBody string) citedExchange {
	x := cite(role, rawURL, status, answerBody)
	x.Body = []byte(body)
	return x
}

func TestImpactFileWriteTraversalJudge(t *testing.T) {
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	marker := "zip-slip-poc-83f1a2c9f0"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"zip slip, marker read back at another path", "Zip slip path traversal", ok, []citedExchange{
			writeCite("proof", "https://app.test/upload?zip=report.zip", 200, "entry=../../../var/www/html/shell.txt&content="+marker, "ok"),
			writeCite("verification", "https://app.test/shell.txt", 200, "", "payload "+marker+" served")}},
		{"arbitrary file write wording", "Arbitrary file write via path traversal", ok, []citedExchange{
			writeCite("proof", "https://app.test/save?name=..%2f..%2fshell.txt", 200, "content="+marker, "ok"),
			writeCite("verification", "https://app.test/shell.txt", 200, "", marker)}},
		{"marker never reappears anywhere else", "Path traversal writes a file", refuse, []citedExchange{
			writeCite("proof", "https://app.test/upload?name=../../shell.txt", 200, "content="+marker, "ok")}},
		{"no traversal sequence in the write", "File upload path traversal", doubt, []citedExchange{
			writeCite("proof", "https://app.test/upload?name=shell.txt", 200, "content="+marker, "ok"),
			writeCite("verification", "https://app.test/shell.txt", 200, "", marker)}},
		{"traversal sent but the write itself was refused", "Path traversal deletes files", doubt, []citedExchange{
			writeCite("proof", "https://app.test/upload?name=../../shell.txt", 403, "content="+marker, "forbidden")}},
		{"only a baseline, no proof", "Zip slip path traversal", doubt, []citedExchange{
			writeCite("baseline", "https://app.test/upload?name=../../shell.txt", 200, "content="+marker, "ok")}},
	} {
		got := ok
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /upload"})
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
