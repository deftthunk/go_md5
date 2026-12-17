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
	lastN   uint64
	lastT   time.Time
}

func startProgress(total uint64, out io.Writer) *progress {
	p := &progress{
		total:   total,
		out:     out,
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
		lastT:   time.Now(),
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
	rate := hashRate(done-p.lastN, now.Sub(p.lastT))
	p.lastN = done
	p.lastT = now
	line := fmt.Sprintf("%d/%d - %d h/sec", done, p.total, rate)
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
