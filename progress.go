//go:build amd64

package main

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type progress struct {
	done    atomic.Uint64
	total   uint64
	out     io.Writer
	stop    chan struct{}
	stopped chan struct{}
	once    sync.Once
	mu      sync.Mutex
	width   int
	hist    []rateSample
}

type rateSample struct {
	t time.Time
	n uint64
}

const rateWindow = 60 * time.Second

func startProgress(total uint64, out io.Writer) *progress {
	now := time.Now()
	p := &progress{
		total:   total,
		out:     out,
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
		hist:    []rateSample{{t: now, n: 0}},
	}
	go p.loop()
	return p
}

func (p *progress) add(n uint64) {
	if p == nil || n == 0 {
		return
	}
	p.done.Add(n)
}

func (p *progress) stopAndWait() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		close(p.stop)
		<-p.stopped
	})
}

func (p *progress) loop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer close(p.stopped)
	for {
		select {
		case <-p.stop:
			p.render(true)
			return
		case <-ticker.C:
			p.render(false)
		}
	}
}

func (p *progress) render(final bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	done := p.done.Load()
	rate := p.note(now, done)
	left, ok := etaRemaining(done, p.total, rate)
	line := fmt.Sprintf("%d/%d - %d h/sec - ETA %s", done, p.total, rate, formatETA(left, ok))
	if pad := p.width - len(line); pad > 0 {
		line += spaces(pad)
	} else {
		p.width = len(line)
	}
	if final {
		fmt.Fprintf(p.out, "\r%s\n", line)
		return
	}
	fmt.Fprintf(p.out, "\r%s", line)
}

// note records a sample and returns the hash rate over the last 60 seconds.
// Until that much history exists, the rate is the average since the first sample.
func (p *progress) note(now time.Time, done uint64) uint64 {
	p.hist = append(p.hist, rateSample{t: now, n: done})
	cutoff := now.Add(-rateWindow)
	drop := 0
	for drop < len(p.hist)-1 && !p.hist[drop+1].t.After(cutoff) {
		drop++
	}
	if drop > 0 {
		p.hist = append([]rateSample(nil), p.hist[drop:]...)
	}
	oldest := p.hist[0]
	return hashRate(done-oldest.n, now.Sub(oldest.t))
}

func etaRemaining(done, total, rate uint64) (time.Duration, bool) {
	if done >= total {
		return 0, true
	}
	if rate == 0 {
		return 0, false
	}
	secs := float64(total-done) / float64(rate)
	return time.Duration(secs * float64(time.Second)), true
}

func formatETA(d time.Duration, ok bool) string {
	if !ok {
		return "--"
	}
	if d < 0 {
		d = 0
	}
	sec := int(d.Round(time.Second) / time.Second)
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func hashRate(delta uint64, elapsed time.Duration) uint64 {
	if delta == 0 || elapsed <= 0 {
		return 0
	}
	return uint64(float64(delta) / elapsed.Seconds())
}

func spaces(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = ' '
	}
	return string(b)
}
