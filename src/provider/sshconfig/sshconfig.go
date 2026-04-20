package sshconfig

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/filipeneves/snitch/src/config"
	"github.com/filipeneves/snitch/src/provider"
)

// Provider reads SSH entries from the local ~/.ssh/config file.
type Provider struct {
	cfg config.SSHConfigProvider
}

// New returns an SSH config provider backed by the given configuration.
func New(cfg config.SSHConfigProvider) *Provider {
	return &Provider{cfg: cfg}
}

func (p *Provider) Name() string { return "ssh_config" }

// Fetch reads and returns all non-wildcard hosts from the SSH config file.
func (p *Provider) Fetch() ([]provider.SSHEntry, error) {
	path, err := ResolvePath(p.cfg)
	if err != nil {
		return nil, err
	}
	return parseSSHConfig(path)
}

// NewHostEntry represents a host block that can be appended to ssh config.
type NewHostEntry struct {
	Alias        string
	HostName     string
	User         string
	Port         int
	IdentityFile string
	Password     string
}

// ResolvePath returns the ssh config path from provider settings.
func ResolvePath(cfg config.SSHConfigProvider) (string, error) {
	path := cfg.Path
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".ssh", "config"), nil
	}

	return expandPath(path), nil
}

// AppendHost appends a Host block to the ssh config file.
func AppendHost(path string, entry NewHostEntry) error {
	alias := strings.TrimSpace(entry.Alias)
	hostname := strings.TrimSpace(entry.HostName)
	if alias == "" || hostname == "" {
		return fmt.Errorf("alias and hostname are required")
	}

	port := entry.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()

	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		if _, err := f.WriteString("\n"); err != nil {
			return err
		}
	}

	if _, err := f.WriteString("Host " + alias + "\n"); err != nil {
		return err
	}
	if _, err := f.WriteString("    HostName " + hostname + "\n"); err != nil {
		return err
	}

	if user := strings.TrimSpace(entry.User); user != "" {
		if _, err := f.WriteString("    User " + user + "\n"); err != nil {
			return err
		}
	}

	if port != 22 {
		if _, err := f.WriteString("    Port " + strconv.Itoa(port) + "\n"); err != nil {
			return err
		}
	}

	if key := strings.TrimSpace(entry.IdentityFile); key != "" {
		if _, err := f.WriteString("    IdentityFile " + key + "\n"); err != nil {
			return err
		}
	}

	if password := strings.TrimSpace(entry.Password); password != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(password))
		if _, err := f.WriteString("    # snitch_password_b64 " + encoded + "\n"); err != nil {
			return err
		}
	}

	return nil
}

type hostEntry struct {
	alias        string
	hostname     string
	user         string
	port         int
	identityFile string
	password     string
}

func parseSSHConfig(path string) ([]provider.SSHEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []provider.SSHEntry
	var current *hostEntry

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "#") {
			if current != nil {
				applySnitchMetadata(line, current)
			}
			continue
		}

		key, value := splitDirective(line)
		if key == "" {
			continue
		}

		switch strings.ToLower(key) {
		case "host":
			if current != nil && !isWildcard(current.alias) {
				entries = append(entries, toSSHEntry(current))
			}
			current = &hostEntry{alias: value}
		case "hostname":
			if current != nil {
				current.hostname = value
			}
		case "user":
			if current != nil {
				current.user = value
			}
		case "port":
			if current != nil {
				if p, err := strconv.Atoi(value); err == nil {
					current.port = p
				}
			}
		case "identityfile":
			if current != nil {
				current.identityFile = expandPath(value)
			}
		}
	}

	if current != nil && !isWildcard(current.alias) {
		entries = append(entries, toSSHEntry(current))
	}

	return entries, scanner.Err()
}

func splitDirective(line string) (string, string) {
	// SSH config supports both space and = as separators.
	for i, ch := range line {
		if ch == ' ' || ch == '\t' || ch == '=' {
			key := line[:i]
			val := strings.TrimSpace(line[i+1:])
			val = strings.Trim(val, `"`)
			return key, val
		}
	}
	return line, ""
}

func isWildcard(alias string) bool {
	return strings.Contains(alias, "*") || strings.Contains(alias, "?")
}

func toSSHEntry(h *hostEntry) provider.SSHEntry {
	host := h.hostname
	if host == "" {
		host = h.alias
	}
	port := h.port
	if port == 0 {
		port = 22
	}
	return provider.SSHEntry{
		Name:     h.alias,
		Host:     host,
		Port:     port,
		User:     h.user,
		KeyFile:  h.identityFile,
		Password: h.password,
		Source:   "ssh_config",
	}
}

func applySnitchMetadata(line string, current *hostEntry) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(line, "#"))
	if !strings.HasPrefix(strings.ToLower(trimmed), "snitch_password_b64") {
		return
	}

	parts := strings.Fields(trimmed)
	if len(parts) < 2 {
		return
	}

	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return
	}

	current.password = string(decoded)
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
