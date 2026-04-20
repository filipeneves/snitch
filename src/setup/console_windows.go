//go:build windows

package setup

import (
	"os"

	"golang.org/x/sys/windows"
)

// resetConsole restores the Windows console input mode to the default
// interactive state. BubbleTea (and other raw-mode programs) may leave the
// console in a raw/no-echo mode when they exit, which breaks ReadString('\n').
func resetConsole() {
	handle := windows.Handle(os.Stdin.Fd())
	const defaultMode = windows.ENABLE_PROCESSED_INPUT |
		windows.ENABLE_LINE_INPUT |
		windows.ENABLE_ECHO_INPUT |
		windows.ENABLE_EXTENDED_FLAGS
	_ = windows.SetConsoleMode(handle, defaultMode)
}
