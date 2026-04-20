package connector

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/filipeneves/snitch/src/provider"
)

// Connect opens an interactive SSH session to the given entry.
func Connect(entry provider.SSHEntry) error {
	// For SSH-config entries the alias is enough — ssh reads the rest from config.
	if entry.Source == "ssh_config" && strings.TrimSpace(entry.Password) == "" {
		if _, err := exec.LookPath("ssh"); err != nil {
			return fmt.Errorf("ssh not found in PATH")
		}
		return run("ssh", entry.Name)
	}

	if entry.Host == "" {
		return fmt.Errorf("no host set for %q — add a custom field named \"Host\" to this item in Bitwarden", entry.Name)
	}

	var args []string
	var cleanup func()
	usePasswordAuth := strings.TrimSpace(entry.Password) != "" && entry.KeyContent == "" && entry.KeyFile == ""

	// Private key from a password manager: write to a temp file.
	if entry.KeyContent != "" {
		tmpFile, err := os.CreateTemp("", "snitch-key-*")
		if err != nil {
			return fmt.Errorf("creating temp key file: %w", err)
		}
		tmpPath := tmpFile.Name()
		cleanup = func() { os.Remove(tmpPath) }

		if _, err := tmpFile.WriteString(entry.KeyContent); err != nil {
			tmpFile.Close()
			cleanup()
			return fmt.Errorf("writing temp key: %w", err)
		}
		tmpFile.Close()

		if err := os.Chmod(tmpPath, 0600); err != nil {
			cleanup()
			return fmt.Errorf("setting key permissions: %w", err)
		}

		args = append(args, "-i", tmpPath)
	} else if entry.KeyFile != "" {
		args = append(args, "-i", entry.KeyFile)
	}

	if entry.Port != 0 && entry.Port != 22 {
		args = append(args, "-p", strconv.Itoa(entry.Port))
	}

	if usePasswordAuth {
		args = append(args,
			"-o", "PreferredAuthentications=password",
			"-o", "PubkeyAuthentication=no",
		)
	}

	target := entry.Host
	if entry.User != "" {
		target = entry.User + "@" + entry.Host
	}
	args = append(args, target)

	var err error
	if usePasswordAuth {
		if _, sshpassErr := exec.LookPath("sshpass"); sshpassErr == nil {
			if _, sshErr := exec.LookPath("ssh"); sshErr != nil {
				return fmt.Errorf("sshpass is installed but ssh not found in PATH")
			}
			sshpassArgs := []string{"-p", entry.Password, "ssh"}
			sshpassArgs = append(sshpassArgs, args...)
			err = run("sshpass", sshpassArgs...)
		} else if runtime.GOOS == "windows" {
			if plinkPath, ok := findPlinkOnWindows(); ok {
				plinkArgs := []string{"-ssh", "-P", strconv.Itoa(entry.Port)}
				if entry.User != "" {
					plinkArgs = append(plinkArgs, "-l", entry.User)
				}
				plinkArgs = append(plinkArgs, "-pw", entry.Password, entry.Host)
				err = run(plinkPath, plinkArgs...)
			} else {
				if _, sshErr := exec.LookPath("ssh"); sshErr != nil {
					return fmt.Errorf("password auth requested but neither plink nor ssh is available in PATH")
				}
				fmt.Fprintln(os.Stderr, "Password is available, but automatic password entry tools were not found. Install one of: sshpass (MSYS2/Git Bash) or PuTTY plink (winget install PuTTY.PuTTY), then restart your terminal. Falling back to interactive password prompt.")
				err = run("ssh", args...)
			}
		} else {
			if _, sshErr := exec.LookPath("ssh"); sshErr != nil {
				return fmt.Errorf("password auth requested but ssh is not available in PATH")
			}
			// sshpass not found — fall back to interactive prompt and let the user type the password.
			fmt.Fprintln(os.Stderr, "sshpass not found; falling back to interactive password prompt.")
			fmt.Fprintln(os.Stderr, "Install sshpass to enable automatic password entry.")
			err = run("ssh", args...)
		}
	} else {
		if _, sshErr := exec.LookPath("ssh"); sshErr != nil {
			return fmt.Errorf("ssh not found in PATH")
		}
		err = run("ssh", args...)
	}
	if cleanup != nil {
		cleanup()
	}
	return err
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func findPlinkOnWindows() (string, bool) {
	if runtime.GOOS != "windows" {
		return "", false
	}

	if path, err := exec.LookPath("plink"); err == nil {
		return path, true
	}

	candidates := []string{}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		candidates = append(candidates, filepath.Join(pf, "PuTTY", "plink.exe"))
	}
	if pfx86 := os.Getenv("ProgramFiles(x86)"); pfx86 != "" {
		candidates = append(candidates, filepath.Join(pfx86, "PuTTY", "plink.exe"))
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidates = append(candidates,
			filepath.Join(local, "Microsoft", "WinGet", "Links", "plink.exe"),
			filepath.Join(local, "Programs", "PuTTY", "plink.exe"),
		)
	}

	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, true
		}
	}

	return "", false
}
