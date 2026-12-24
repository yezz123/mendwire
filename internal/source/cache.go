package source

import (
	"context"
	"errors"
	"sync"
)

// cache remembers successful fetches, so that scanning several repositories in
// one run asks each question once. Those who ask while a fetch is running wait
// for its outcome. Failures are not remembered.
type cache[T any] struct {
	mu      sync.Mutex
	entries map[string]*cacheEntry[T]
}

// cacheEntry is the outcome of one fetch. It can be read once done is closed.
type cacheEntry[T any] struct {
	done  chan struct{}
	value T
	err   error
}

func (c *cache[T]) get(ctx context.Context, key string, fetch func() (T, error)) (T, error) {
	for {
		entry, first := c.entry(key)
		if first {
			c.fill(key, entry, fetch)
			return entry.value, entry.err
		}
		select {
		case <-entry.done:
		case <-ctx.Done():
			var none T
			return none, ctx.Err()
		}
		// That the first one was stopped says nothing about the answer.
		if !errors.Is(entry.err, context.Canceled) {
			return entry.value, entry.err
		}
	}
}

// fill fetches the value of an entry. When the fetch crashes, those who wait for
// it go on with an error.
func (c *cache[T]) fill(key string, entry *cacheEntry[T], fetch func() (T, error)) {
	entry.err = errors.New("the first request for this has crashed")
	defer func() {
		if entry.err != nil {
			c.forget(key)
		}
		close(entry.done)
	}()
	entry.value, entry.err = fetch()
}

// entry returns the entry for the key, and whether the caller is the first one
// and has to fetch.
func (c *cache[T]) entry(key string) (entry *cacheEntry[T], first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, known := c.entries[key]; known {
		return entry, false
	}
	if c.entries == nil {
		c.entries = map[string]*cacheEntry[T]{}
	}
	entry = &cacheEntry[T]{done: make(chan struct{})}
	c.entries[key] = entry
	return entry, true
}

func (c *cache[T]) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}
