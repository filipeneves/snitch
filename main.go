package main

import (
	"fmt"
	"os"

	"github.com/filipeneves/snitch/src/config"
	"github.com/filipeneves/snitch/src/connector"
	"github.com/filipeneves/snitch/src/provider"
	"github.com/filipeneves/snitch/src/provider/bitwarden"
	"github.com/filipeneves/snitch/src/provider/passbolt"
	"github.com/filipeneves/snitch/src/provider/sshconfig"
	"github.com/filipeneves/snitch/src/setup"
	"github.com/filipeneves/snitch/src/tui"
)

// Version is the current release. Overridable via -ldflags "-X main.Version=x.y.z".
var Version = "0.1.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "setup":
			if err := setup.Run(); err != nil {
				fmt.Fprintf(os.Stderr, "Setup error: %v\n", err)
				os.Exit(1)
			}
			return
		case "version", "--version", "-v":
			fmt.Println("snitch " + Version)
			return
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	providers := buildProviders(cfg)

	var entries []provider.SSHEntry
	var warnings []string
	sshConfigPath := ""

	if cfg.Providers.SSHConfig.Enabled {
		path, err := sshconfig.ResolvePath(cfg.Providers.SSHConfig)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("[ssh_config] unable to resolve config path for adding entries: %v", err))
		} else {
			sshConfigPath = path
		}
	}

	fetchedEntries, fetchWarnings := tui.FetchWithSpinner(providers)
	entries = append(entries, fetchedEntries...)
	warnings = append(warnings, fetchWarnings...)

	if len(entries) == 0 {
		fmt.Fprintln(os.Stderr, "No SSH entries found.")
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "  %s\n", w)
		}
		os.Exit(1)
	}

	selected, err := tui.Run(entries, warnings, sshConfigPath, Version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "TUI error: %v\n", err)
		os.Exit(1)
	}
	if selected == nil {
		// User quit without selecting
		os.Exit(0)
	}

	fmt.Fprintf(os.Stderr, "Connecting to %s (%s@%s:%d)…\n",
		selected.Name, selected.User, selected.Host, selected.Port)

	if err := connector.Connect(*selected); err != nil {
		fmt.Fprintf(os.Stderr, "SSH error: %v\n", err)
		os.Exit(1)
	}
}

// buildProviders constructs the list of enabled providers from the config.
func buildProviders(cfg *config.Config) []provider.Provider {
	var out []provider.Provider
	if cfg.Providers.SSHConfig.Enabled {
		out = append(out, sshconfig.New(cfg.Providers.SSHConfig))
	}
	if cfg.Providers.Bitwarden.Enabled {
		out = append(out, bitwarden.New(cfg.Providers.Bitwarden))
	}
	if cfg.Providers.Passbolt.Enabled {
		out = append(out, passbolt.New(cfg.Providers.Passbolt))
	}
	return out
}
