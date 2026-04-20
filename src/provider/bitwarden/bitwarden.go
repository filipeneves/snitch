package bitwarden

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/filipeneves/snitch/src/config"
	"github.com/filipeneves/snitch/src/provider"
)

// Provider fetches SSH entries from Bitwarden via the `bw` CLI.
type Provider struct {
	cfg config.BitwardenProvider
}

// New returns a Bitwarden provider backed by the given configuration.
func New(cfg config.BitwardenProvider) *Provider {
	return &Provider{cfg: cfg}
}

func (p *Provider) Name() string { return "bitwarden" }

// Fetch syncs the Bitwarden vault and returns all SSH Key items as SSHEntries.
func (p *Provider) Fetch() ([]provider.SSHEntry, error) {
	bwPath, err := resolveBW()
	if err != nil {
		return nil, err
	}

	// Sync vault (best-effort, ignore errors)
	_ = exec.Command(bwPath, "sync").Run()

	out, err := exec.Command(bwPath, "list", "items").Output()
	if err != nil {
		if os.Getenv("BW_SESSION") == "" {
			return nil, fmt.Errorf("bw list items failed: BW_SESSION is not set.\n  Run: $env:BW_SESSION = (bw unlock --raw)")
		}
		return nil, fmt.Errorf("bw list items failed (is your vault unlocked?): %w", err)
	}

	var items []bwItem
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("parsing bw output: %w", err)
	}

	var entries []provider.SSHEntry
	for _, item := range items {
		// Only process SSH Key type items (Bitwarden type 5)
		if item.Type != 5 {
			continue
		}
		if entry, ok := parseItem(item, p.cfg.Fields); ok {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// ---------- Bitwarden JSON structs ----------

type bwItem struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Type   int       `json:"type"`
	Login  *bwLogin  `json:"login,omitempty"`
	Fields []bwField `json:"fields,omitempty"`
	Notes  string    `json:"notes,omitempty"`
	SSHKey *bwSSHKey `json:"sshKey,omitempty"`
}

type bwLogin struct {
	Username string  `json:"username,omitempty"`
	Password string  `json:"password,omitempty"`
	URIs     []bwURI `json:"uris,omitempty"`
}

type bwURI struct {
	URI string `json:"uri"`
}

type bwField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type bwSSHKey struct {
	PrivateKey  string `json:"privateKey,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	Fingerprint string `json:"keyFingerprint,omitempty"`
}

// ---------- parsing logic ----------

func parseItem(item bwItem, fields config.BitwardenFields) (provider.SSHEntry, bool) {
	entry := provider.SSHEntry{
		Name:   item.Name,
		Port:   22,
		Source: "bitwarden",
	}

	// SSH Key item type (Bitwarden type 5)
	if item.SSHKey != nil && item.SSHKey.PrivateKey != "" {
		entry.KeyContent = item.SSHKey.PrivateKey
	}

	// Extract from login fields
	if item.Login != nil {
		if item.Login.Username != "" {
			entry.User = item.Login.Username
		}
		if item.Login.Password != "" {
			entry.Password = item.Login.Password
		}
		if len(item.Login.URIs) > 0 {
			entry.Host = provider.CleanHost(item.Login.URIs[0].URI)
		}
	}

	// Extract / override from custom fields
	for _, f := range item.Fields {
		name := strings.ToLower(f.Name)
		switch {
		case matchField(name, fields.Host, "host", "hostname", "server", "ip", "address"):
			entry.Host = f.Value
		case matchField(name, fields.Port, "port"):
			if v, err := strconv.Atoi(f.Value); err == nil {
				entry.Port = v
			}
		case matchField(name, fields.User, "user", "username", "login"):
			if entry.User == "" {
				entry.User = f.Value
			}
		case matchField(name, fields.Password, "password", "pass", "ssh_password", "sshpassword"):
			entry.Password = f.Value
		case matchField(name, "", "private_key", "privatekey", "ssh_key", "sshkey", "key", "identity"):
			entry.KeyContent = f.Value
		}
	}

	// SSH Key items may not have a host URI — still include them using the item name as alias
	return entry, true
}

// matchField reports whether fieldName matches a configured override or any of the default aliases.
// When override is non-empty only the override is accepted; otherwise the defaults are used.
func matchField(fieldName, override string, defaults ...string) bool {
	if override != "" {
		return fieldName == strings.ToLower(override)
	}
	for _, d := range defaults {
		if fieldName == d {
			return true
		}
	}
	return false
}

// resolveBW returns the path to the bw CLI, checking PATH first then the
// winget packages directory as a fallback on Windows.
func resolveBW() (string, error) {
	if path, err := exec.LookPath("bw"); err == nil {
		return path, nil
	}
	if runtime.GOOS == "windows" {
		// winget installs bw.exe here but doesn't always add it to PATH
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			candidate := filepath.Join(local, "Microsoft", "WinGet", "Packages",
				"Bitwarden.CLI_Microsoft.Winget.Source_8wekyb3d8bbwe", "bw.exe")
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
			// glob for any Bitwarden.CLI winget package in case the hash changes
			matches, _ := filepath.Glob(filepath.Join(local, "Microsoft", "WinGet", "Packages", "Bitwarden.CLI_*", "bw.exe"))
			if len(matches) > 0 {
				return matches[0], nil
			}
		}
	}
	return "", fmt.Errorf("bitwarden CLI (bw) not found.\n  Install: winget install Bitwarden.CLI\n  Then add it to PATH or restart your terminal")
}
