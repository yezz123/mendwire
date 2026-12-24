package journal

import (
	"context"
	"log/slog"
	"slices"
	"strings"
)

// Handler returns a handler for the messages of a log.
func (j *Journal) Handler() slog.Handler { return handler{journal: j} }

type handler struct {
	journal *Journal
	group   string
	values  []Value
}

// Enabled implements slog.Handler.
func (h handler) Enabled(_ context.Context, level slog.Level) bool {
	return h.journal != nil && level >= slog.LevelInfo
}

// Handle implements slog.Handler.
func (h handler) Handle(_ context.Context, record slog.Record) error {
	values := slices.Clone(h.values)
	record.Attrs(func(attr slog.Attr) bool {
		values = h.add(values, attr)
		return true
	})
	h.journal.write(Entry{Log: &Log{Level: strings.ToLower(record.Level.String()), Message: record.Message, Values: values}})
	return nil
}

// WithAttrs implements slog.Handler.
func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.values = slices.Clone(h.values)
	for _, attr := range attrs {
		h.values = h.add(h.values, attr)
	}
	return h
}

// WithGroup implements slog.Handler.
func (h handler) WithGroup(name string) slog.Handler {
	h.group += name + "."
	return h
}

func (h handler) add(values []Value, attr slog.Attr) []Value {
	text := attr.Value.Resolve().String()
	if attr.Equal(slog.Attr{}) || text == "" { // most messages have an empty error
		return values
	}
	return append(values, Value{h.group + attr.Key, text})
}
