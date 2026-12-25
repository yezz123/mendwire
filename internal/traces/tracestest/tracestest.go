// Package tracestest plays a service that takes traces, and reads them back.
package tracestest

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Key is what the service wants in the header X-Api-Key.
const Key = "the-key-of-the-service-1234567890"

// Span is a step as the service got it.
type Span struct {
	Trace, ID, Parent, Name string
	Start, End              uint64
	Values                  map[string]any
	Failed                  bool
	Problem                 string
}

// Service plays the service.
type Service struct {
	URL string

	mu       sync.Mutex
	spans    []Span
	requests int
}

// Start starts a service. It ends with the test.
func Start(t *testing.T) *Service {
	t.Helper()
	s := &Service{}
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/otel/v1/traces" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("X-Api-Key") != Key {
			t.Errorf("the service got %s %s with %v", r.Method, r.URL, r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests++
		s.spans = append(s.spans, read(body)...)
	}))
	t.Cleanup(server.Close)
	s.URL = server.URL + "/otel"
	return s
}

// Getenv is an environment that sends the work on the repositories to the service.
func (s *Service) Getenv(repositories string) func(string) string {
	return func(name string) string {
		return map[string]string{
			"MENDWIRE_TRACES": repositories, "OTEL_EXPORTER_OTLP_ENDPOINT": s.URL, "OTEL_EXPORTER_OTLP_HEADERS": "x-api-key=" + Key + ",Some-Agent=mendwire",
		}[name]
	}
}

// Spans returns what the service got, in this order.
func (s *Service) Spans() []Span {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Span(nil), s.spans...)
}

// Requests counts the requests.
func (s *Service) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// Tree draws the steps. Each line has the name of one, and its problem.
func (s *Service) Tree() string {
	var out strings.Builder
	spans := s.Spans()
	var draw func(parent string, depth int)
	draw = func(parent string, depth int) {
		for _, span := range spans {
			if span.Parent != parent {
				continue
			}
			fmt.Fprintf(&out, "%s%s", strings.Repeat("  ", depth), span.Name)
			if span.Failed {
				fmt.Fprintf(&out, " ! %s", span.Problem)
			}
			out.WriteString("\n")
			draw(span.ID, depth+1)
		}
	}
	draw("", 0)
	return out.String()
}

// field is one field of a message of Protocol Buffers.
type field struct {
	number  uint64
	value   uint64
	content []byte
}

func fields(message []byte) []field {
	var found []field
	for len(message) > 0 {
		tag, size := binary.Uvarint(message)
		message = message[size:]
		one := field{number: tag >> 3}
		switch tag & 7 {
		case 0:
			one.value, size = binary.Uvarint(message)
			message = message[size:]
		case 1:
			one.value, message = binary.LittleEndian.Uint64(message), message[8:]
		case 2:
			length, size := binary.Uvarint(message)
			message = message[size:]
			one.content, message = message[:length], message[length:]
		default:
			panic(fmt.Sprintf("form %d is not used", tag&7))
		}
		found = append(found, one)
	}
	return found
}

func inside(message []byte, number uint64) [][]byte {
	var found [][]byte
	for _, one := range fields(message) {
		if one.number == number {
			found = append(found, one.content)
		}
	}
	return found
}

func read(body []byte) []Span {
	var spans []Span
	for _, resource := range inside(body, 1) {
		for _, scope := range inside(resource, 2) {
			for _, encoded := range inside(scope, 2) {
				spans = append(spans, readSpan(encoded))
			}
		}
	}
	return spans
}

func readSpan(encoded []byte) Span {
	span := Span{Values: map[string]any{}}
	for _, one := range fields(encoded) {
		switch one.number {
		case 1:
			span.Trace = hex.EncodeToString(one.content)
		case 2:
			span.ID = hex.EncodeToString(one.content)
		case 4:
			span.Parent = hex.EncodeToString(one.content)
		case 5:
			span.Name = string(one.content)
		case 7:
			span.Start = one.value
		case 8:
			span.End = one.value
		case 9:
			name, value := readValue(one.content)
			span.Values[name] = value
		case 15:
			for _, part := range fields(one.content) {
				switch part.number {
				case 2:
					span.Problem = string(part.content)
				case 3:
					span.Failed = part.value == 2
				}
			}
		}
	}
	return span
}

func readValue(encoded []byte) (name string, value any) {
	name = string(inside(encoded, 1)[0])
	one := fields(inside(encoded, 2)[0])[0]
	switch one.number {
	case 1:
		return name, string(one.content)
	case 2:
		return name, one.value == 1
	case 3:
		return name, int(one.value) //nolint:gosec // it was one before
	}
	return name, math.Float64frombits(one.value)
}
