package machoent

import (
	"os/exec"
	"runtime"
	"strings"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// InspectSigning inspects macOS code-signing identity (Team ID, Authority, Identifier)
// and runs `codesign --verify --strict` when executing on macOS.
// On non-macOS hosts it falls back gracefully to entitlements Team ID without falsely
// claiming signature verification passed.
func InspectSigning(targetPath string, entitlements map[string]string) *model.SigningInfo {
	info := &model.SigningInfo{}
	if entitlements != nil {
		if tid := entitlements["com.apple.developer.team-identifier"]; tid != "" {
			info.TeamID = tid
		}
		if aid := entitlements["com.apple.application-identifier"]; aid != "" {
			info.Identifier = aid
		}
	}

	if runtime.GOOS != "darwin" {
		if info.TeamID == "" && info.Identifier == "" {
			return nil
		}
		info.VerifyDetail = "unverified (non-macOS host)"
		return info
	}

	// `codesign -dvv` outputs signing metadata on stderr
	if out, err := exec.Command("codesign", "-dvv", targetPath).CombinedOutput(); err == nil || len(out) > 0 {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "TeamIdentifier="):
				v := strings.TrimPrefix(line, "TeamIdentifier=")
				if v != "" && v != "not set" {
					info.TeamID = v
				}
			case strings.HasPrefix(line, "Authority=") && info.Authority == "":
				info.Authority = strings.TrimPrefix(line, "Authority=")
			case strings.HasPrefix(line, "Identifier="):
				info.Identifier = strings.TrimPrefix(line, "Identifier=")
			}
		}
	}

	if info.TeamID == "" && info.Authority == "" && info.Identifier == "" {
		return nil
	}

	// Inside restricted sandboxes macOS SecurityServer is unreachable and `codesign -dvv`
	// reports Authority=(unavailable); avoid emitting false signature-tampering alerts.
	if info.Authority == "(unavailable)" {
		info.VerifyDetail = "unverified (SecurityServer unavailable)"
		return info
	}

	// Strict verification of main signature (shallow for speed on large Electron bundles;
	// verifies main executable & Info.plist code directory seal)
	verifyCmd := exec.Command("codesign", "--verify", "--strict", targetPath)
	vOut, vErr := verifyCmd.CombinedOutput()
	valid := vErr == nil
	info.SignatureValid = &valid
	if valid {
		info.VerifyDetail = "valid (codesign --verify --strict)"
	} else {
		msg := strings.TrimSpace(string(vOut))
		if msg == "" {
			msg = vErr.Error()
		}
		if len(msg) > 160 {
			msg = msg[:160] + "..."
		}
		info.VerifyDetail = "failed: " + msg
	}
	return info
}
