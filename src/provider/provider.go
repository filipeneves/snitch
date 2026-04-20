package provider

import "strings"

// SSHEntry represents a single SSH connection target.
type SSHEntry struct {
	Name       string // Display name shown in the TUI
	Host       string // Hostname or IP address
	Port       int    // SSH port (default 22)
	User       string // SSH username
	KeyFile    string // Path to an identity file (from ssh config)
	KeyContent string // Raw private key content (from password managers)
	Password   string // SSH password (from password managers)
	Source     string // Provider name that supplied this entry
}

// Provider fetches SSH entries from a credential source.
// Implement this interface and register it in main.go to add a new provider.
type Provider interface {
	Name() string
	Fetch() ([]SSHEntry, error)
}

// CleanHost strips scheme prefixes, path suffixes, and port suffixes from a
// raw URI or hostname string, returning a bare hostname or IP address.
func CleanHost(uri string) string {
	uri = strings.TrimPrefix(uri, "ssh://")
	uri = strings.TrimPrefix(uri, "http://")
	uri = strings.TrimPrefix(uri, "https://")
	if idx := strings.Index(uri, "/"); idx > 0 {
		uri = uri[:idx]
	}
	if idx := strings.LastIndex(uri, ":"); idx > 0 {
		uri = uri[:idx]
	}
	return uri
}
