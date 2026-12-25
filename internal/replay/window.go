package replay

// WindowSize is the number of recent packet counters tracked by the bitmap.
const WindowSize = 64

// Window tracks seen packet counters using a 64-bit sliding window bitmap.
// Bit 0 represents last; bit i represents last - i.
type Window struct {
	initialized bool
	last        uint64
	bitmap      uint64
}

// Allow returns true if counter has not been seen yet and falls within the
// active window, then marks it as seen. Duplicate and expired counters return false.
func (w *Window) Allow(counter uint64) bool {
	if !w.initialized {
		w.initialized = true
		w.last = counter
		w.bitmap = 1
		return true
	}

	if counter > w.last {
		diff := counter - w.last
		if diff >= WindowSize {
			// Entire window jumped forward; clear old history.
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << diff) | 1
		}
		w.last = counter
		return true
	}

	diff := w.last - counter
	if diff >= WindowSize {
		return false
	}

	mask := uint64(1) << diff
	if w.bitmap&mask != 0 {
		return false
	}

	w.bitmap |= mask
	return true
}
