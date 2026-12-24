package parallel

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRunDoesAllTheWork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var running, most atomic.Int32
		done := make([]bool, 10)
		err := Run(t.Context(), len(done), 3, func(_ context.Context, i int) error {
			most.Store(max(most.Load(), running.Add(1)))
			time.Sleep(time.Second)
			running.Add(-1)
			done[i] = true
			return nil
		})
		if err != nil || most.Load() != 3 {
			t.Errorf("err = %v, %d ran at the same time", err, most.Load())
		}
		for i, ok := range done {
			if !ok {
				t.Errorf("number %d is missing", i)
			}
		}
	})
	if err := Run(t.Context(), 0, 0, nil); err != nil {
		t.Errorf("without any work: %v", err)
	}
}

// waits ends when somebody stops it.
func waits(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestTheFirstErrorStopsTheOthers(t *testing.T) {
	t.Parallel()
	failed := errors.New("no answer")
	err := Run(t.Context(), 3, 3, func(ctx context.Context, i int) error {
		if i == 1 {
			return failed
		}
		return waits(ctx)
	})
	if !errors.Is(err, failed) {
		t.Errorf("err = %v", err)
	}
}

func TestACrashReachesTheCaller(t *testing.T) {
	t.Parallel()
	var crash Crash
	func() {
		defer func() { crash = NewCrash(recover()) }()
		_ = Run(t.Context(), 3, 3, func(ctx context.Context, i int) error {
			if i > 0 {
				return waits(ctx)
			}
			return Run(ctx, 1, 1, func(context.Context, int) error { return mistake() })
		})
	}()
	if crash.Value != "nobody thought of this" || !strings.Contains(crash.Stack, "parallel.mistake") {
		t.Errorf("the crash is %+v", crash)
	}
	if text := crash.String(); !strings.HasPrefix(text, "nobody thought of this\n\ngoroutine ") {
		t.Errorf("Go prints %q", text)
	}
}

func mistake() error { panic("nobody thought of this") }

// An error that comes first must not hide the crash.
func TestACrashCountsMoreThanAnError(t *testing.T) {
	t.Parallel()
	defer func() {
		if value := NewCrash(recover()).Value; value != "nobody thought of this" {
			t.Errorf("the crash is %v", value)
		}
	}()
	err := Run(t.Context(), 2, 2, func(ctx context.Context, i int) error {
		if i == 0 {
			return errors.New("no answer")
		}
		_ = waits(ctx)
		return mistake()
	})
	t.Errorf("the crash is lost, and the error is %v", err)
}
