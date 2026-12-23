package marker

import (
	"strings"
	"testing"
)

type record struct {
	Name string `json:"name"`
	Day  int    `json:"day"`
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	// Text from outside must neither end the comment nor mention a person.
	want := record{Name: "a --> b <!-- mendwire @octocat\n\u2028", Day: 7}
	text, err := Append("# Title\n\nText\n\n", want)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(text, "-->") != 1 || strings.Contains(text, "@") || !strings.HasPrefix(text, "# Title\n\nText\n\n"+prefix) {
		t.Errorf("text = %q", text)
	}
	var got record
	if !Read(text, &got) || got != want {
		t.Errorf("record = %+v, want %+v", got, want)
	}
	if got := Strip(text); got != "# Title\n\nText\n\n" {
		t.Errorf("without the record = %q", got)
	}
}

func TestTheLastRecordCounts(t *testing.T) {
	t.Parallel()
	text := "quoted: <!-- mendwire {\"name\":\"old\"} -->\n"
	text, err := Append(text, record{Name: "new"})
	if err != nil {
		t.Fatal(err)
	}
	var got record
	if !Read(text, &got) || got.Name != "new" {
		t.Errorf("record = %+v", got)
	}
}

func TestReadIgnoresWhatIsNoRecord(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"", "no comment", "<!-- other {} -->", "<!-- mendwire {} ", "<!-- mendwire {\"name\":} -->",
		"<!-- mendwire {\"name\":\"cut", "<!-- mendwire {\"name\":7} -->",
	} {
		if Read(text, new(record)) {
			t.Errorf("found a record in %q", text)
		}
	}
	if got := Strip("no comment"); got != "no comment" {
		t.Errorf("text without a record = %q", got)
	}
}

func TestAppendRefusesWhatJSONCannotHold(t *testing.T) {
	t.Parallel()
	if _, err := Append("", make(chan int)); err == nil {
		t.Error("no error")
	}
}
