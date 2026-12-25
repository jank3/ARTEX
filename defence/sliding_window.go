package defence

import (
	"math"
	"sort"
	"time"
)

// SlidingWindow maintains a time-bounded ring of events for real-time
// rate analysis. Unlike the Detector's simple callTimes slice, this window
// supports:
//   - Configurable window duration
//   - Per-target (host/path) rate tracking
//   - Exponential decay for stale events
//   - Burst detection with configurable thresholds
//
// This mirrors what a SIEM like Splunk/QRadar does with "real-time analytics".
type SlidingWindow struct {
	// Window is the duration of the analysis window.
	Window time.Duration
	// Events are the raw timestamps, kept sorted.
	events []time.Time
	// Per-target event tracking: target -> [timestamps]
	targetEvents map[string][]time.Time
	// Burst threshold: min events in window to flag a burst.
	BurstThreshold int
	// DecayFactor: exponential decay rate (0.0 = no decay, 1.0 = full decay per window).
	// Used to weight older events less in rate calculations.
	DecayFactor float64
}

// NewSlidingWindow creates a window with sensible defaults for
// agentic-attack detection (10s window, 8+ events = burst).
func NewSlidingWindow() *SlidingWindow {
	return &SlidingWindow{
		Window:         10 * time.Second,
		events:         make([]time.Time, 0, 64),
		targetEvents:   make(map[string][]time.Time),
		BurstThreshold: 8,
		DecayFactor:    0.3,
	}
}

// NewSlidingWindowCustom creates a window with explicit parameters.
func NewSlidingWindowCustom(window time.Duration, burstThreshold int, decay float64) *SlidingWindow {
	return &SlidingWindow{
		Window:         window,
		events:         make([]time.Time, 0, 64),
		targetEvents:   make(map[string][]time.Time),
		BurstThreshold: burstThreshold,
		DecayFactor:    decay,
	}
}

// Add records an event at timestamp t. If target is non-empty, it's also
// tracked per-target for host-level rate analysis.
func (w *SlidingWindow) Add(t time.Time, target string) {
	w.events = append(w.events, t)
	if target != "" {
		w.targetEvents[target] = append(w.targetEvents[target], t)
	}
	w.evict(t)
}

// evict removes events older than the window relative to the latest event.
func (w *SlidingWindow) evict(now time.Time) {
	cutoff := now.Add(-w.Window)
	w.events = evictBefore(w.events, cutoff)
	for target, evts := range w.targetEvents {
		w.targetEvents[target] = evictBefore(evts, cutoff)
		if len(w.targetEvents[target]) == 0 {
			delete(w.targetEvents, target)
		}
	}
}

func evictBefore(ts []time.Time, cutoff time.Time) []time.Time {
	// Find first index >= cutoff (binary search since slice is append-only)
	i := sort.Search(len(ts), func(i int) bool {
		return !ts[i].Before(cutoff)
	})
	if i == 0 {
		return ts
	}
	return ts[i:]
}

// Rate returns the current event rate (events per second) over the window.
// Uses exponential decay weighting: recent events count more.
func (w *SlidingWindow) Rate(now time.Time) float64 {
	w.evict(now)
	n := len(w.events)
	if n < 2 {
		return 0
	}
	windowSec := w.Window.Seconds()
	if windowSec == 0 {
		windowSec = 1
	}
	// Apply decay: weight = decay^(age_seconds / window_seconds)
	weightedSum := 0.0
	for _, t := range w.events {
		age := now.Sub(t).Seconds() / windowSec
		if age > 1 {
			age = 1
		}
		weight := 1.0
		if w.DecayFactor > 0 {
			weight = 1 - w.DecayFactor*age
			if weight < 0.1 {
				weight = 0.1
			}
		}
		weightedSum += weight
	}
	return weightedSum / windowSec
}

// IsBurst checks if the current event count exceeds the burst threshold.
func (w *SlidingWindow) IsBurst() bool {
	return len(w.events) >= w.BurstThreshold
}

// TargetRate returns the event rate for a specific target (host/path).
func (w *SlidingWindow) TargetRate(target string, now time.Time) float64 {
	evts, ok := w.targetEvents[target]
	if !ok || len(evts) < 2 {
		return 0
	}
	windowSec := w.Window.Seconds()
	if windowSec == 0 {
		windowSec = 1
	}
	// Apply same decay
	weightedSum := 0.0
	for _, t := range evts {
		age := now.Sub(t).Seconds() / windowSec
		if age > 1 {
			age = 1
		}
		weight := 1.0
		if w.DecayFactor > 0 {
			weight = 1 - w.DecayFactor*age
			if weight < 0.1 {
				weight = 0.1
			}
		}
		weightedSum += weight
	}
	return weightedSum / windowSec
}

// TargetBurst checks if a specific target is in a burst state.
func (w *SlidingWindow) TargetBurst(target string) bool {
	evts, ok := w.targetEvents[target]
	return ok && len(evts) >= w.BurstThreshold
}

// Count returns the total number of events currently in the window.
func (w *SlidingWindow) Count() int {
	return len(w.events)
}

// Targets returns all tracked targets with their event counts.
func (w *SlidingWindow) Targets() map[string]int {
	out := make(map[string]int, len(w.targetEvents))
	for t, evts := range w.targetEvents {
		out[t] = len(evts)
	}
	return out
}

// Reset clears all events (start a fresh analysis window).
func (w *SlidingWindow) Reset() {
	w.events = w.events[:0]
	for k := range w.targetEvents {
		delete(w.targetEvents, k)
	}
}

// Interval returns the average gap between consecutive events (in seconds).
// A low interval = high frequency = likely machine-generated.
func (w *SlidingWindow) Interval(now time.Time) float64 {
	w.evict(now)
	if len(w.events) < 2 {
		return 0
	}
	total := w.events[len(w.events)-1].Sub(w.events[0]).Seconds()
	gaps := len(w.events) - 1
	if gaps == 0 {
		return 0
	}
	return total / float64(gaps)
}

// Jitter measures the variance of inter-event intervals. Machine-generated
// traffic has near-zero jitter; human traffic is highly variable.
// Returns 0.0 for < 3 events (insufficient data).
func (w *SlidingWindow) Jitter(now time.Time) float64 {
	w.evict(now)
	n := len(w.events)
	if n < 3 {
		return 0
	}
	gaps := make([]float64, n-1)
	for i := 1; i < n; i++ {
		gaps[i-1] = w.events[i].Sub(w.events[i-1]).Seconds()
	}
	// Mean
	mean := 0.0
	for _, g := range gaps {
		mean += g
	}
	mean /= float64(len(gaps))
	// Variance
	variance := 0.0
	for _, g := range gaps {
		diff := g - mean
		variance += diff * diff
	}
	variance /= float64(len(gaps))
	// Coefficient of variation (stddev / mean) — normalized jitter
	if mean == 0 {
		return 0
	}
	return math.Sqrt(variance) / mean
}
