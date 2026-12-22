package source

import "sync"

// cache remembers successful fetches, so that scanning several repositories in
// one run asks each question once. Failures are not remembered.
type cache[T any] struct {
	mu     sync.Mutex
	values map[string]T
}

func (c *cache[T]) get(key string, fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	value, ok := c.values[key]
	c.mu.Unlock()
	if ok {
		return value, nil
	}
	value, err := fetch()
	if err != nil {
		return value, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.values == nil {
		c.values = map[string]T{}
	}
	c.values[key] = value
	return value, nil
}
