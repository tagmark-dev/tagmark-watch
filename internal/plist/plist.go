package plist

import (
	"encoding/json"
	"os"
	"os/exec"
	"sort"
	"strings"
)

type Info struct {
	BundleID     string
	BundleName   string
	ShortVersion string
	BundleVersion string
	Executable   string
	PrivacyKeys  map[string]string
	URLSchemes   []string
}

// ParseInfoPlist reads a macOS Info.plist using `plutil -convert json` (handles both
// binary and XML plists cleanly on macOS).
func ParseInfoPlist(plistPath string) (*Info, error) {
	if _, err := os.Stat(plistPath); err != nil {
		return nil, err
	}
	cmd := exec.Command("plutil", "-convert", "json", "-o", "-", plistPath)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}

	info := &Info{
		BundleID:      strVal(raw["CFBundleIdentifier"]),
		BundleName:    strVal(raw["CFBundleName"]),
		ShortVersion:  strVal(raw["CFBundleShortVersionString"]),
		BundleVersion: strVal(raw["CFBundleVersion"]),
		Executable:    strVal(raw["CFBundleExecutable"]),
		PrivacyKeys:   make(map[string]string),
	}

	for k, v := range raw {
		if strings.HasPrefix(k, "NS") && strings.HasSuffix(k, "UsageDescription") {
			if s := strVal(v); s != "" {
				info.PrivacyKeys[k] = s
			}
		}
	}

	schemeSet := make(map[string]struct{})
	if urlTypes, ok := raw["CFBundleURLTypes"].([]any); ok {
		for _, item := range urlTypes {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if schemes, ok := m["CFBundleURLSchemes"].([]any); ok {
				for _, s := range schemes {
					if sv := strVal(s); sv != "" {
						schemeSet[sv] = struct{}{}
					}
				}
			}
		}
	}
	for s := range schemeSet {
		info.URLSchemes = append(info.URLSchemes, s)
	}
	sort.Strings(info.URLSchemes)
	return info, nil
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}
