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
	if again, err := Append(Strip(text), got); err != nil || again != text {
		t.Errorf("written again = %q, %v", again, err)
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

// GitHub's editor puts the cursor at the end, so that is where people write.
func TestStripKeepsWhatPeopleWrite(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"Text\n\n<!-- mendwire {} -->\n":                                      "Text\n\n",
		"Text\n\n<!-- mendwire {} -->\nA note.\n":                             "Text\n\nA note.\n",
		"Text\r\n\r\n<!-- mendwire {} -->\r\n\r\nA note.":                     "Text\r\n\r\nA note.",
		"quoted: <!-- mendwire {} -->\n\n<!-- mendwire {} --><!-- a note -->": "quoted: <!-- mendwire {} -->\n\n<!-- a note -->",
		"Text\n\n<!-- mendwire {\"name\":":                                    "Text\n\n",
	} {
		if got := Strip(text); got != want {
			t.Errorf("Strip(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestAppendRefusesWhatJSONCannotHold(t *testing.T) {
	t.Parallel()
	if _, err := Append("", make(chan int)); err == nil {
		t.Error("no error")
	}
}

// Anyone may edit the text that Read looks at, and Append gets text from outside.
func FuzzRead(f *testing.F) {
	f.Add("Text\n\n<!-- mendwire {\"name\":\"a\",\"day\":1} -->\n", "a --> b @octocat")
	f.Add("<!-- mendwire <!-- mendwire {} --> -->", "<!-- mendwire ")
	f.Add("<!-- mendwire {\"name\":", "\\@\u2028\"")
	f.Fuzz(func(t *testing.T, text, name string) {
		Read(text, new(record)) // must not panic
		want := record{Name: strings.ToValidUTF8(name, "?"), Day: len(text)}
		written, err := Append(text, want)
		if err != nil {
			t.Fatal(err)
		}
		var got record
		if !Read(written, &got) || got != want {
			t.Errorf("read %+v from %q, want %+v", got, written, want)
		}
		if again, err := Append(Strip(written), got); err != nil || again != written {
			t.Errorf("written again = %q, %v, want %q", again, err, written)
		}
	})
}

func TestSameComparesOnlyTheRecords(t *testing.T) {
	t.Parallel()
	const known = "Text\n\n<!-- mendwire {\"name\":\"a\"} -->\n"
	for text, want := range map[string]bool{
		"Other words\r\n\r\n<!-- mendwire {\"name\":\"a\"} -->\r\nA note.": true,
		"Text\n\n<!-- mendwire {\"name\":\"b\"} -->\n":                     false,
		"Text\n": false,
	} {
		if Same(known, text) != want || Same(text, known) != want {
			t.Errorf("Same(%q) = %t", text, !want)
		}
	}
	if Same("no record", "no record") {
		t.Error("two texts without a record have the same one")
	}
}
