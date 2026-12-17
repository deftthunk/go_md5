//go:build amd64

package main

import (
	"testing"
	"time"
)

func TestSmoothRateWindow(t *testing.T) {
	start := time.Unix(0, 0)
	p := &progress{hist: []rateSample{{t: start, n: 0}}}
	// 100 hashes each second for 90 seconds. After the window fills, the
	// rate must ignore the first 30 seconds and stay at 100 h/sec.
	var rate uint64
	for sec := 1; sec <= 90; sec++ {
		rate = p.note(start.Add(time.Duration(sec)*time.Second), uint64(sec*100))
	}
	if rate != 100 {
		t.Fatalf("smoothed rate %d, want 100", rate)
	}
	span := p.hist[len(p.hist)-1].t.Sub(p.hist[0].t)
	if span < rateWindow || span > rateWindow+time.Second {
		t.Fatalf("window span %s", span)
	}
}

func TestETARemaining(t *testing.T) {
	left, ok := etaRemaining(100, 500, 100)
	if !ok || left != 4*time.Second {
		t.Fatalf("eta %s ok %v", left, ok)
	}
	if _, ok := etaRemaining(0, 10, 0); ok {
		t.Fatal("zero rate should be unknown")
	}
	left, ok = etaRemaining(10, 10, 0)
	if !ok || left != 0 {
		t.Fatalf("done eta %s ok %v", left, ok)
	}
}

func TestFormatETA(t *testing.T) {
	if got := formatETA(0, false); got != "--" {
		t.Fatalf("unknown %q", got)
	}
	if got := formatETA(45*time.Second, true); got != "45s" {
		t.Fatalf("seconds %q", got)
	}
	if got := formatETA(3*time.Minute+5*time.Second, true); got != "3m05s" {
		t.Fatalf("minutes %q", got)
	}
	if got := formatETA(2*time.Hour+15*time.Minute+9*time.Second, true); got != "2h15m09s" {
		t.Fatalf("hours %q", got)
	}
}
