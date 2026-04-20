package setup

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/filipeneves/snitch/src/config"
)

// Run walks the user through an interactive provider setup wizard and
// persists the resulting configuration to disk.
func Run() error {
	resetConsole()
	fmt.Println()
	fmt.Println("  snitch setup — interactive configuration wizard")
	fmt.Println("  ─────────────────────────────────────────────────")
	fmt.Println()

	cfgPath, err := config.Path()
	if err != nil {
		return fmt.Errorf("cannot determine config path: %w", err)
	}

	// Load existing config so we preserve any values the user already has.
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading existing config: %w", err)
	}

	r := bufio.NewReader(os.Stdin)

	// ── ssh_config ────────────────────────────────────────────────────────────
	fmt.Println("  [1/3] Local SSH config (~/.ssh/config)")
	cfg.Providers.SSHConfig.Enabled = promptBool(r, "  Enable?", cfg.Providers.SSHConfig.Enabled)
	fmt.Println()

	// ── Bitwarden ─────────────────────────────────────────────────────────────
	fmt.Println("  [2/3] Bitwarden")
	bwWanted := promptBool(r, "  Enable?", cfg.Providers.Bitwarden.Enabled)
	cfg.Providers.Bitwarden.Enabled = bwWanted
	if bwWanted {
		if err := ensureBitwarden(r); err != nil {
			fmt.Printf("  ! Bitwarden setup warning: %v\n", err)
		}
	}
	fmt.Println()

	// ── Passbolt ──────────────────────────────────────────────────────────────
	fmt.Println("  [3/3] Passbolt")
	pbWanted := promptBool(r, "  Enable?", cfg.Providers.Passbolt.Enabled)
	cfg.Providers.Passbolt.Enabled = pbWanted
	if pbWanted {
		cfg.Providers.Passbolt.ServerURL = promptString(r,
			"  Server URL (e.g. https://passbolt.example.com)", cfg.Providers.Passbolt.ServerURL)
		cfg.Providers.Passbolt.PrivateKeyFile = promptString(r,
			"  PGP private key file path (e.g. ~/.config/snitch/passbolt_key.asc)", cfg.Providers.Passbolt.PrivateKeyFile)
		cfg.Providers.Passbolt.Passphrase = promptSecret(r,
			"  GPG passphrase (leave blank to keep current / enter later)", cfg.Providers.Passbolt.Passphrase)
		cfg.Providers.Passbolt.Search = promptString(r,
			"  Filter resources by search term (leave blank for all)", cfg.Providers.Passbolt.Search)
	}
	fmt.Println()

	// ── Save ──────────────────────────────────────────────────────────────────
	if err := config.Save(cfg, cfgPath); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}

	fmt.Printf("  ✓ Config saved to %s\n", cfgPath)
	fmt.Println("  Run `snitch` to start.")
	fmt.Println()
	return nil
}

// ensureBitwarden checks whether the bw CLI is present, and if not,
// offers to install it via the platform-appropriate package manager.
func ensureBitwarden(r *bufio.Reader) error {
	if _, err := exec.LookPath("bw"); err == nil {
		out, _ := exec.Command("bw", "--version").Output()
		fmt.Printf("  ✓ Bitwarden CLI already installed (bw %s)\n", strings.TrimSpace(string(out)))
		fmt.Println("  Make sure your vault is unlocked before running snitch (`bw unlock`).")
		return nil
	}

	fmt.Println("  ! Bitwarden CLI (bw) not found in PATH.")

	install := promptBool(r, "  Attempt automatic install now?", true)
	if !install {
		printBWManualInstructions()
		return nil
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		fmt.Println("  → Running: winget install Bitwarden.CLI")
		cmd = exec.Command("winget", "install", "--id", "Bitwarden.CLI", "-e")
	case "darwin":
		fmt.Println("  → Running: brew install bitwarden-cli")
		cmd = exec.Command("brew", "install", "bitwarden-cli")
	default:
		// Linux: prefer npm as the universal option, advise distro package otherwise
		if _, err := exec.LookPath("npm"); err == nil {
			fmt.Println("  → Running: npm install -g @bitwarden/cli")
			cmd = exec.Command("npm", "install", "-g", "@bitwarden/cli")
		} else {
			fmt.Println("  npm not found. Install bw manually:")
			printBWManualInstructions()
			return nil
		}
	}

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		printBWManualInstructions()
		return fmt.Errorf("install command failed: %w", err)
	}

	if _, err := exec.LookPath("bw"); err != nil {
		fmt.Println("  Install finished but bw is not yet in PATH.")
		fmt.Println("  Restart your terminal and run `snitch setup` again, or add bw to your PATH manually.")
		return nil
	}

	out, _ := exec.Command("bw", "--version").Output()
	fmt.Printf("  ✓ Bitwarden CLI installed (bw %s)\n", strings.TrimSpace(string(out)))
	fmt.Println("  Log in with `bw login` then unlock with `bw unlock` before running snitch.")
	return nil
}

func printBWManualInstructions() {
	fmt.Println()
	fmt.Println("  Manual install options:")
	fmt.Println("    Windows : winget install Bitwarden.CLI")
	fmt.Println("    macOS   : brew install bitwarden-cli")
	fmt.Println("    Linux   : npm install -g @bitwarden/cli")
	fmt.Println("              or download from https://bitwarden.com/help/cli/")
	fmt.Println()
}

// ---------- prompt helpers ----------

func promptBool(r *bufio.Reader, prompt string, current bool) bool {
	def := "Y/n"
	if !current {
		def = "y/N"
	}
	for {
		fmt.Printf("%s [%s]: ", prompt, def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return current
		}
		switch strings.ToLower(line) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		default:
			fmt.Println("  Please enter y or n.")
		}
	}
}

func promptString(r *bufio.Reader, prompt, current string) string {
	if current != "" {
		fmt.Printf("%s [%s]: ", prompt, current)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return current
	}
	return line
}

// promptSecret shows the prompt but does not echo the current value.
func promptSecret(r *bufio.Reader, prompt, current string) string {
	hint := "(set)"
	if current == "" {
		hint = "(not set)"
	}
	fmt.Printf("%s [%s]: ", prompt, hint)
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return current
	}
	return line
}
