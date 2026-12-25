package traces

import (
	"encoding/binary"
	"math"
	"time"
)

// maxBody is how large a request gets before the next one begins.
const maxBody = 2 << 20

// These numbers come from trace.proto, common.proto and resource.proto of
// OpenTelemetry. Few of them are needed, so no library is.
const (
	kindInternal = 1
	statusError  = 2

	asVarint = 0
	asFixed  = 1
	asBytes  = 2
)

// message is one message of Protocol Buffers while it grows.
type message []byte

func (m *message) tag(field, form uint64) { *m = binary.AppendUvarint(*m, field<<3|form) }

func (m *message) number(field, value uint64) {
	m.tag(field, asVarint)
	*m = binary.AppendUvarint(*m, value)
}

func (m *message) fixed(field, value uint64) {
	m.tag(field, asFixed)
	*m = binary.LittleEndian.AppendUint64(*m, value)
}

func (m *message) bytes(field uint64, content []byte) {
	m.tag(field, asBytes)
	*m = binary.AppendUvarint(*m, uint64(len(content)))
	*m = append(*m, content...)
}

// encode returns the requests with all spans, in their order.
func encode(spans []*Span, version string) [][]byte {
	var bodies [][]byte
	var batch message
	flush := func() {
		if len(batch) == 0 {
			return
		}
		var service, resource, scope, body message
		service.bytes(1, attribute{"service.name", "mendwire"}.encode())
		scope.bytes(1, []byte("mendwire"))
		scope.bytes(2, []byte(version))
		var inScope message
		inScope.bytes(1, scope)
		inScope = append(inScope, batch...)
		resource.bytes(1, service)
		resource.bytes(2, inScope)
		body.bytes(1, resource)
		bodies = append(bodies, body)
		batch = nil
	}
	for _, span := range spans {
		encoded := span.encode()
		if len(batch)+len(encoded) > maxBody {
			flush()
		}
		batch.bytes(2, encoded)
	}
	flush()
	return bodies
}

func (s *Span) encode() []byte {
	var m message
	m.bytes(1, s.tree.id[:])
	m.bytes(2, s.id[:])
	if s.parent != [8]byte{} {
		m.bytes(4, s.parent[:])
	}
	m.bytes(5, []byte(s.name))
	m.number(6, kindInternal)
	m.fixed(7, nanoseconds(s.start))
	m.fixed(8, nanoseconds(s.end))
	for _, attribute := range s.attributes {
		m.bytes(9, attribute.encode())
	}
	if s.problem != "" {
		var status message
		status.bytes(2, []byte(s.problem))
		status.number(3, statusError)
		m.bytes(15, status)
	}
	return m
}

func nanoseconds(at time.Time) uint64 { return uint64(max(0, at.UnixNano())) }

func (a attribute) encode() []byte {
	var value, m message
	switch known := a.value.(type) {
	case string:
		value.bytes(1, []byte(known))
	case bool:
		yes := uint64(0)
		if known {
			yes = 1
		}
		value.number(2, yes)
	case int64:
		value.number(3, uint64(known)) //nolint:gosec // the format wants a negative number in this way
	case float64:
		value.fixed(4, math.Float64bits(known))
	}
	m.bytes(1, []byte(a.name))
	m.bytes(2, value)
	return m
}
