// Package parallel does several things at the same time.
package parallel

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync/atomic"

	"golang.org/x/sync/errgroup"
)

// Run does the work with the numbers 0 to n-1, at most limit of them at the same
// time. The first error stops the others and is returned when all have ended.
//
// A panic in the work comes back as a panic here, where the caller can catch it.
// In a goroutine of its own, it would end the whole program.
func Run(ctx context.Context, n, limit int, work func(ctx context.Context, i int) error) error {
	var first atomic.Pointer[Crash]
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(limit)
	for i := range n {
		group.Go(func() (err error) {
			defer func() {
				if value := recover(); value != nil {
					crash := NewCrash(value)
					first.CompareAndSwap(nil, &crash)
					err = errors.New("a crash") // stops the others
				}
			}()
			return work(groupContext, i)
		})
	}
	err := group.Wait()
	if crash := first.Load(); crash != nil {
		panic(*crash)
	}
	return err
}

// Crash is a panic together with the stack of the place where it began.
type Crash struct {
	Value any
	Stack string
}

// NewCrash returns the crash for what recover returned. It has to be called in
// the same deferred function.
func NewCrash(value any) Crash {
	if crash, known := value.(Crash); known {
		return crash
	}
	return Crash{Value: value, Stack: string(debug.Stack())}
}

// String returns all that is known, because Go prints it when nobody catches the
// crash.
func (c Crash) String() string {
	return fmt.Sprintf("%v\n\n%s", c.Value, c.Stack)
}
