package tui

import (
	"fmt"
	"os"
	"time"

	"github.com/filipeneves/snitch/src/provider"
)

// FetchWithSpinner runs all providers while showing a terminal spinner on
// stderr. The spinner line is cleared before returning so the main TUI has a
// clean screen.
func FetchWithSpinner(providers []provider.Provider) ([]provider.SSHEntry, []string) {
	done := make(chan struct{})

	go func() {
		// bouncing ball inside brackets, bullet in purple
		const b = "\033[35m●\033[0m"
		frames := []string{
			"[" + b + "      ]",
			"[ " + b + "     ]",
			"[  " + b + "    ]",
			"[   " + b + "   ]",
			"[    " + b + "  ]",
			"[     " + b + " ]",
			"[      " + b + "]",
			"[     " + b + " ]",
			"[    " + b + "  ]",
			"[   " + b + "   ]",
			"[  " + b + "    ]",
			"[ " + b + "     ]",
		}
		i := 0
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				// clear the spinner line
				fmt.Fprint(os.Stderr, "\r\033[K")
				return
			case <-ticker.C:
				fmt.Fprintf(os.Stderr, "\r%s Fetching entries…", frames[i%len(frames)])
				i++
			}
		}
	}()

	var entries []provider.SSHEntry
	var warnings []string
	for _, p := range providers {
		e, err := p.Fetch()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("[%s] %v", p.Name(), err))
			continue
		}
		entries = append(entries, e...)
	}

	close(done)
	// give the goroutine a moment to clear the line before the TUI starts
	time.Sleep(10 * time.Millisecond)
	return entries, warnings
}
