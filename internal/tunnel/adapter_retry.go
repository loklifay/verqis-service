package tunnel

import "time"

// After boot the service starts before Windows installs network devices, so a
// refused adapter is retried with growing waits for a few minutes. After that
// the next network change asks again.
const (
	adapterRetryFirst   = 5 * time.Second
	adapterRetryCeiling = time.Minute
	adapterRetryWindow  = 5 * time.Minute
)

type adapterRetry struct {
	since time.Time
	spent int
}

// next answers how long to wait before the next try, or false once the window
// that opened with the first refusal is over.
func (r *adapterRetry) next(now time.Time) (time.Duration, bool) {
	if r.since.IsZero() {
		r.since = now
	}
	if now.Sub(r.since) >= adapterRetryWindow {
		return 0, false
	}
	wait := doubled(adapterRetryFirst, r.spent, adapterRetryCeiling)
	r.spent++
	return wait, true
}

func (r *adapterRetry) forget() { *r = adapterRetry{} }
