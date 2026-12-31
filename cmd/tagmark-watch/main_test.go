package main

import (
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

func TestResolveSkippedHealthPreservesIncompleteErrorOnDryRun(t *testing.T) {
	prevOK := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)

	prevHealth := model.TargetHealth{
		TargetID:      "claude-desktop",
		SourceType:    "squirrel_json",
		Status:        "ERROR",
		LatestVersion: "20.10192.2",
		LastCheckedAt: prevOK,
		LastSuccessAt: prevOK,
		Error:         "incomplete scan (PARTIAL): failed parsing ASAR archive app.asar: bad header",
	}
	th := model.TargetHealth{
		TargetID:      "claude-desktop",
		SourceType:    "squirrel_json",
		LastCheckedAt: now,
		LastSuccessAt: prevHealth.LastSuccessAt,
		LatestVersion: prevHealth.LatestVersion,
	}
	partialSnap := &model.Snapshot{
		Target:          "Claude Desktop",
		Version:         "20.10192.2",
		UpstreamVersion: "20.10192.2",
		ScanStatus:      model.ScanStatusPartial,
		ScanErrors:      []string{"failed parsing ASAR archive app.asar: bad header"},
	}

	got := resolveSkippedHealth(th, prevHealth, partialSnap, "20.10192.2", true, now)
	if got.Status != "ERROR" {
		t.Fatalf("expected dry-run after partial scan to preserve ERROR status, got %q", got.Status)
	}
	if !strings.Contains(got.Error, "incomplete scan (PARTIAL)") {
		t.Fatalf("expected incomplete scan error preserved, got %q", got.Error)
	}
	if !got.LastSuccessAt.Equal(prevOK) {
		t.Fatalf("expected LastSuccessAt not to advance during incomplete dry-run; got %v want %v", got.LastSuccessAt, prevOK)
	}

	// Once a rescan produces a COMPLETE snapshot, a subsequent dry-run clears ERROR to OK.
	completeSnap := &model.Snapshot{
		Target:          "Claude Desktop",
		Version:         "20.10192.2",
		UpstreamVersion: "20.10192.2",
		ScanStatus:      model.ScanStatusComplete,
	}
	recovered := resolveSkippedHealth(th, got, completeSnap, "20.10192.2", true, now)
	if recovered.Status != "OK" || recovered.Error != "" || !recovered.LastSuccessAt.Equal(now) {
		t.Fatalf("expected COMPLETE snapshot to restore OK health, got %+v", recovered)
	}
}

func TestResolveSkippedHealthPreservesDownloadFailureBeforeRescan(t *testing.T) {
	prevOK := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)

	prevHealth := model.TargetHealth{
		TargetID:      "cursor",
		SourceType:    "json_api",
		Status:        "ERROR",
		LatestVersion: "3.36.19",
		LastCheckedAt: prevOK,
		LastSuccessAt: prevOK,
		Error:         "download: HTTP 503",
	}
	th := model.TargetHealth{
		TargetID:      "cursor",
		SourceType:    "json_api",
		LastCheckedAt: now,
		LastSuccessAt: prevHealth.LastSuccessAt,
		LatestVersion: prevHealth.LatestVersion,
	}

	// New version 3.36.20 is still unrecorded (alreadyHave=false) when a dry-run checks again
	got := resolveSkippedHealth(th, prevHealth, nil, "3.36.20", false, now)
	if got.Status != "ERROR" || got.Error != "download: HTTP 503" {
		t.Fatalf("expected dry-run to preserve unrecovered download failure, got %+v", got)
	}
	if !got.LastSuccessAt.Equal(prevOK) {
		t.Fatalf("expected LastSuccessAt unchanged, got %v", got.LastSuccessAt)
	}
}

func TestSyncExitCodeSeparatesPartialFromTotalFailure(t *testing.T) {
	for _, c := range []struct{ attempted, failures, want int }{
		{6, 0, 0}, {6, 1, exitPartialFailure}, {6, 5, exitPartialFailure}, {6, 6, 1}, {1, 1, 1},
	} {
		if got := syncExitCode(c.attempted, c.failures); got != c.want {
			t.Errorf("syncExitCode(%d, %d) = %d, want %d", c.attempted, c.failures, got, c.want)
		}
	}
}
