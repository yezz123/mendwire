package source

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestCacheAsksOnceAtATime(t *testing.T) {
	t.Parallel()
	for _, failure := range []error{nil, errors.New("an outage")} {
		synctest.Test(t, func(t *testing.T) {
			var cached cache[string]
			var asked atomic.Int32
			release := make(chan struct{})
			fetch := func() (string, error) {
				asked.Add(1)
				<-release
				return "answer", failure
			}
			var group sync.WaitGroup
			for range 4 {
				group.Go(func() {
					if got, err := cached.get(t.Context(), "key", fetch); got != "answer" || !errors.Is(err, failure) {
						t.Errorf("got %q, %v", got, err)
					}
				})
			}
			synctest.Wait()
			close(release)
			group.Wait()
			if got := asked.Load(); got != 1 {
				t.Errorf("asked %d times, want 1", got)
			}
			// An answer is remembered, a failure is not.
			want := int32(1)
			if failure != nil {
				want = 2
			}
			if _, _ = cached.get(t.Context(), "key", fetch); asked.Load() != want {
				t.Errorf("after %v: asked %d times, want %d", failure, asked.Load(), want)
			}
		})
	}
}

func TestCacheSurvivesAStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var cached cache[string]
		first, stopFirst := context.WithCancel(t.Context())
		waiting, stopWaiting := context.WithCancel(t.Context())
		var group sync.WaitGroup
		ask := func(ctx context.Context, want string, wantErr error) {
			group.Go(func() {
				got, err := cached.get(ctx, "key", func() (string, error) {
					if ctx != first {
						return "answer", nil
					}
					<-ctx.Done()
					return "", ctx.Err()
				})
				if got != want || !errors.Is(err, wantErr) {
					t.Errorf("got %q, %v, want %q, %v", got, err, want, wantErr)
				}
			})
			synctest.Wait()
		}
		ask(first, "", context.Canceled)
		ask(waiting, "", context.Canceled)
		ask(t.Context(), "answer", nil) // asks again when the first one is stopped
		stopWaiting()
		synctest.Wait()
		stopFirst()
		group.Wait()
	})
}
