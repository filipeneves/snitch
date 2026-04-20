package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config is the top-level snitch configuration.
type Config struct {
	Providers ProvidersConfig `yaml:"providers"`
}

// ProvidersConfig holds the configuration for each credential provider.
type ProvidersConfig struct {
	SSHConfig SSHConfigProvider `yaml:"ssh_config"`
	Bitwarden BitwardenProvider `yaml:"bitwarden"`
	Passbolt  PassboltProvider  `yaml:"passbolt"`
}

// SSHConfigProvider reads hosts from the local SSH config file.
type SSHConfigProvider struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path,omitempty"` // defaults to ~/.ssh/config
}

// BitwardenFields maps logical SSH entry attributes to Bitwarden custom field names.
// When a field name is set, only that exact name (case-insensitive) is matched.
// When empty, the built-in default aliases are used.
type BitwardenFields struct {
	Host     string `yaml:"host,omitempty"`
	User     string `yaml:"user,omitempty"`
	Port     string `yaml:"port,omitempty"`
	Password string `yaml:"password,omitempty"`
}

// BitwardenProvider fetches SSH entries via the `bw` CLI.
type BitwardenProvider struct {
	Enabled bool `yaml:"enabled"`
	// Fields optionally overrides the Bitwarden custom field names used for each attribute.
	Fields BitwardenFields `yaml:"fields,omitempty"`
}

// PassboltProvider fetches SSH entries from a Passbolt server.
type PassboltProvider struct {
	Enabled        bool   `yaml:"enabled"`
	ServerURL      string `yaml:"server_url,omitempty"`
	PrivateKeyFile string `yaml:"private_key_file,omitempty"`
	Passphrase     string `yaml:"passphrase,omitempty"`     // GPG passphrase (direct)
	PassphraseEnv  string `yaml:"passphrase_env,omitempty"` // env var holding GPG passphrase
	Search         string `yaml:"search,omitempty"`         // filter resources by name
}

// Dir returns the snitch config directory.
func Dir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "snitch"), nil
}

// Path returns the full path to config.yaml.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.yaml"), nil
}

// Load reads the configuration from disk, creating a default file if absent.
func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, fmt.Errorf("determining config path: %w", err)
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := createDefault(path); err != nil {
			return nil, fmt.Errorf("creating default config: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Created default config at %s\n", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	return &cfg, nil
}

// Save writes cfg to the given path as YAML, preserving the header comment.
func Save(cfg *Config, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	header := "# snitch — SSH connection manager\n# Config: " + path + "\n\n"
	return os.WriteFile(path, append([]byte(header), data...), 0600)
}

func createDefault(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	defaultConfig := `# snitch — SSH connection manager
# Config: ` + path + `

providers:
  # Local SSH config file (~/.ssh/config)
  ssh_config:
    enabled: true
    # path: "~/.ssh/config"  # optional, uses default location

  # Bitwarden (requires the 'bw' CLI, logged-in and unlocked)
  # Store SSH entries as Login items with:
  #   - URI = hostname or IP
  #   - Username = SSH user
  #   - Custom fields: port, private_key
  bitwarden:
    enabled: false
    # Optionally override the Bitwarden custom field names used to read each attribute.
    # When not set, a set of common aliases is tried (host/hostname/server/ip, user/username, etc.).
    # fields:
    #   host: "Hostname"
    #   user: "SSH User"
    #   port: "SSH Port"
    #   password: "SSH Password"

  # Passbolt (requires server credentials)
  # SSH entries are resources where:
  #   - URI = hostname or IP
  #   - Username = SSH user
  #   - Secret (password) = private key content
  passbolt:
    enabled: false
    # server_url: "https://passbolt.example.com"
    # private_key_file: "~/.config/snitch/passbolt_key.asc"
    # passphrase: ""                              # GPG passphrase (direct)
    # passphrase_env: "SNITCH_PASSBOLT_PASSWORD"  # or via env var
    # search: "ssh"         # filter resources by name
`
	return os.WriteFile(path, []byte(defaultConfig), 0600)
}
