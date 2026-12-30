package store_test

import (
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/store"
)

func TestStoreSnapshotHistoryAndHealth(t *testing.T) {
	st := store.New(t.TempDir())

	s1 := &model.Snapshot{Target: "Codex CLI", Version: "0.179.0", Kind: "tarball", ScannedAt: time.Now().UTC()}
	prev, err := st.SaveSnapshot("codex-cli", s1)
	if err != nil || prev != nil {
		t.Fatalf("unexpected first save: prev=%v err=%v", prev, err)
	}
	if !st.HasVersion("codex-cli", "0.179.0") {
		t.Fatalf("expected HasVersion true")
	}

	s2 := &model.Snapshot{Target: "Codex CLI", Version: "0.180.0", Kind: "tarball", ScannedAt: time.Now().UTC()}
	prev, err = st.SaveSnapshot("codex-cli", s2)
	if err != nil || prev == nil || prev.Version != "0.179.0" {
		t.Fatalf("expected prev 0.179.0, got prev=%+v err=%v", prev, err)
	}

	h := &model.HealthReport{
		UpdatedAt: time.Now().UTC(),
		Targets: map[string]model.TargetHealth{
			"codex-cli": {TargetID: "codex-cli", Status: "OK", LatestVersion: "0.180.0", LastCheckedAt: time.Now().UTC()},
		},
	}
	if err := st.SaveHealth(h); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.LoadHealth()
	if err != nil || loaded.Targets["codex-cli"].Status != "OK" {
		t.Fatalf("failed loading health: %+v err=%v", loaded, err)
	}
}
