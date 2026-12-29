package fetch

import (
	"encoding/json"
	"os"
	"time"
)

type Config struct {
	SiteTitle       string         `json:"site_title"`
	SiteURL         string         `json:"site_url"`
	SiteDescription string         `json:"site_description"`
	Targets         []TargetConfig `json:"targets"`
}

type TargetConfig struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Vendor   string       `json:"vendor"`
	Category string       `json:"category"` // "desktop" or "cli"
	Homepage string       `json:"homepage"`
	Source   SourceConfig `json:"source"`
}

type SourceConfig struct {
	Type         string `json:"type"`                    // npm, github_release, squirrel_json, sparkle_appcast, homebrew_cask
	Package      string `json:"package,omitempty"`       // npm package name
	Repo         string `json:"repo,omitempty"`          // github owner/repo
	AssetPattern string `json:"asset_pattern,omitempty"` // regex for github release asset name
	FallbackNPM  string `json:"fallback_npm,omitempty"`  // optional npm fallback
	URL          string `json:"url,omitempty"`           // squirrel_json or sparkle_appcast URL
	Cask         string `json:"cask,omitempty"`          // homebrew cask token
}

// Release describes a resolved upstream version and its downloadable artifact URL.
type Release struct {
	TargetID    string
	Version     string
	DownloadURL string
	Filename    string
	PublishedAt time.Time
	SourceType  string
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}
