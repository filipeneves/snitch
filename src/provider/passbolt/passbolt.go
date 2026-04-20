package passbolt

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"

	"github.com/filipeneves/snitch/src/config"
	"github.com/filipeneves/snitch/src/provider"
)

// Provider fetches SSH entries from a Passbolt server using the Go SDK.
type Provider struct {
	cfg config.PassboltProvider
}

// New returns a Passbolt provider backed by the given configuration.
func New(cfg config.PassboltProvider) *Provider {
	return &Provider{cfg: cfg}
}

func (p *Provider) Name() string { return "passbolt" }

// Fetch logs into the Passbolt server and returns all matching resources as SSHEntries.
func (p *Provider) Fetch() ([]provider.SSHEntry, error) {
	keyPath := expandPath(p.cfg.PrivateKeyFile)
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading private key %s: %w", keyPath, err)
	}

	passphrase := p.cfg.Passphrase
	if passphrase == "" && p.cfg.PassphraseEnv != "" {
		passphrase = os.Getenv(p.cfg.PassphraseEnv)
	}

	ctx := context.Background()

	client, err := api.NewClient(nil, "", p.cfg.ServerURL, prepareAuthKey(string(keyData)), passphrase)
	if err != nil {
		return nil, fmt.Errorf("creating passbolt client: %w", err)
	}

	// Required for Passbolt v5 instances where metadata keys rotate.
	client.MetadataKeyUpdatedCallback = func(ctx context.Context, trusted bool, fingerprint string, signTime time.Time) error {
		return nil
	}

	if err := client.Login(ctx); err != nil {
		return nil, fmt.Errorf("passbolt login: %w", err)
	}
	defer client.Logout(ctx) //nolint:errcheck

	client.PreFetchCaches(ctx)

	resources, err := client.GetResources(ctx, &api.GetResourcesOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing resources: %w", err)
	}

	search := strings.ToLower(p.cfg.Search)
	decryptionFailures := 0
	searchMisses := 0
	hostMisses := 0

	var entries []provider.SSHEntry
	for _, r := range resources {
		_, name, username, uri, password, description, err := helper.GetResource(ctx, client, r.ID)
		if err != nil {
			decryptionFailures++
			continue // skip resources we cannot decrypt
		}

		displayName := strings.TrimSpace(name)
		if displayName == "" {
			displayName = strings.TrimSpace(r.Name)
		}

		// Filter after decryption because list metadata may not include
		// the final user-visible fields (name/username/uri/description).
		if search != "" && !matchesSearch(search, displayName, username, uri, description) {
			searchMisses++
			continue
		}

		entry := provider.SSHEntry{
			Name:   displayName,
			Host:   inferHost(uri, displayName, description),
			Port:   22,
			User:   username,
			Source: "passbolt",
		}

		// The "password" field might contain a private SSH key
		if looksLikeKey(password) {
			entry.KeyContent = password
		} else if strings.TrimSpace(password) != "" {
			entry.Password = password
		}
		// Or it could be in the description
		if entry.KeyContent == "" && looksLikeKey(description) {
			entry.KeyContent = description
		}

		if entry.Password == "" {
			entry.Password = extractFieldValue(description, "password", "pass", "ssh_password", "sshpassword")
		}

		if port := extractPort(uri); port > 0 {
			entry.Port = port
		} else if port := extractPortFromText(description); port > 0 {
			entry.Port = port
		}

		if entry.Host != "" {
			entries = append(entries, entry)
		} else {
			hostMisses++
		}
	}

	if len(entries) == 0 {
		if len(resources) == 0 {
			return nil, nil
		}

		return nil, fmt.Errorf(
			"no usable SSH resources found (total=%d, decrypt_failures=%d, search_misses=%d, host_misses=%d)",
			len(resources),
			decryptionFailures,
			searchMisses,
			hostMisses,
		)
	}

	return entries, nil
}

// ---------- helpers ----------

func matchesSearch(search string, fields ...string) bool {
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), search) {
			return true
		}
	}
	return false
}

func prepareAuthKey(raw string) string {
	clean := strings.ReplaceAll(raw, "\r\n", "\n")
	clean = strings.TrimSpace(clean)

	header := "-----BEGIN PGP PRIVATE KEY BLOCK-----"
	footer := "-----END PGP PRIVATE KEY BLOCK-----"

	if strings.HasPrefix(clean, header) {
		content := strings.TrimPrefix(clean, header)
		content = strings.TrimSuffix(content, footer)
		content = strings.TrimSpace(content)

		// Ensure key format is accepted by go-passbolt parser across exports.
		return fmt.Sprintf("%s\nVersion: GnuPG v2\n\n%s\n%s\n", header, content, footer)
	}

	return clean
}

func looksLikeKey(s string) bool {
	return strings.Contains(s, "PRIVATE KEY")
}

func inferHost(uri, name, description string) string {
	if host := provider.CleanHost(uri); host != "" {
		return host
	}

	if host := extractFieldValue(description, "host", "hostname", "server", "address", "ip"); host != "" {
		return provider.CleanHost(host)
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}

	parts := strings.Fields(name)
	candidate := parts[len(parts)-1]
	if isLikelyHost(candidate) {
		return provider.CleanHost(candidate)
	}

	if isLikelyHost(name) {
		return provider.CleanHost(name)
	}

	return ""
}

func extractFieldValue(text string, keys ...string) string {
	if text == "" {
		return ""
	}

	keySet := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		keySet[strings.ToLower(key)] = struct{}{}
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}

		k := strings.TrimSpace(strings.ToLower(line[:idx]))
		if _, ok := keySet[k]; !ok {
			continue
		}

		v := strings.TrimSpace(line[idx+1:])
		v = strings.Trim(v, "\"'")
		if v != "" {
			return v
		}
	}

	return ""
}

func extractPortFromText(text string) int {
	v := extractFieldValue(text, "port")
	if v == "" {
		return 0
	}

	p, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	if p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func isLikelyHost(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}

	if strings.ContainsAny(s, " @/\\") {
		return false
	}

	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '.', '-', '_', ':':
			continue
		default:
			return false
		}
	}

	return true
}

func extractPort(uri string) int {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return 0
	}

	if p := extractPortFromHostPort(uri); p > 0 {
		return p
	}

	parseCandidates := []string{uri}
	if !strings.Contains(uri, "://") {
		parseCandidates = append(parseCandidates, "ssh://"+uri)
	}

	for _, candidate := range parseCandidates {
		u, err := url.Parse(candidate)
		if err != nil {
			continue
		}

		if p := extractPortFromHostPort(u.Host); p > 0 {
			return p
		}
	}

	return 0
}

func extractPortFromHostPort(value string) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}

	if idx := strings.IndexAny(value, "/?#"); idx >= 0 {
		value = value[:idx]
	}

	if at := strings.LastIndex(value, "@"); at >= 0 {
		value = value[at+1:]
	}

	if _, port, err := net.SplitHostPort(value); err == nil {
		if p, ok := parsePort(port); ok {
			return p
		}
	}

	if idx := strings.LastIndex(value, ":"); idx > 0 {
		if p, ok := parsePort(value[idx+1:]); ok {
			return p
		}
	}

	return 0
}

func parsePort(value string) (int, bool) {
	p, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, false
	}

	if p <= 0 || p > 65535 {
		return 0, false
	}

	return p, true
}

func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") || path == "~" {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
