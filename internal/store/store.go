package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

var unsafeNameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

type Store struct {
	Root string
}

type HistoryEntry struct {
	Version   string    `json:"version"`
	File      string    `json:"file"`
	ScannedAt time.Time `json:"scanned_at"`
}

type StoredDiff struct {
	TargetID string            `json:"target_id"`
	Slug     string            `json:"slug"`
	Report   *model.DiffReport `json:"report"`
	Markdown string            `json:"-"`
}

func New(root string) *Store {
	return &Store{Root: root}
}

func SafeFilename(v string) string {
	s := unsafeNameRe.ReplaceAllString(strings.TrimSpace(v), "_")
	if s == "" {
		return "unknown"
	}
	return s
}

func (s *Store) snapDir(targetID string) string {
	return filepath.Join(s.Root, "snapshots", SafeFilename(targetID))
}

func (s *Store) diffDir(targetID string) string {
	return filepath.Join(s.Root, "diffs", SafeFilename(targetID))
}

func (s *Store) LoadHistory(targetID string) ([]HistoryEntry, error) {
	p := filepath.Join(s.snapDir(targetID), "history.json")
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hist []HistoryEntry
	if err := json.Unmarshal(b, &hist); err != nil {
		return nil, err
	}
	return hist, nil
}

func (s *Store) HasVersion(targetID, version string) bool {
	hist, err := s.LoadHistory(targetID)
	if err != nil {
		return false
	}
	for _, h := range hist {
		if h.Version == version {
			return true
		}
	}
	return false
}

func (s *Store) LatestSnapshot(targetID string) (*model.Snapshot, error) {
	hist, err := s.LoadHistory(targetID)
	if err != nil || len(hist) == 0 {
		return nil, err
	}
	last := hist[len(hist)-1]
	return s.LoadSnapshotFile(filepath.Join(s.snapDir(targetID), last.File))
}

func (s *Store) LoadSnapshotFile(p string) (*model.Snapshot, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var snap model.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// SaveSnapshot stores snap under data/snapshots/<targetID>/<version>.json, appends it to
// history.json, and returns the previous latest snapshot (if any and with a different version).
func (s *Store) SaveSnapshot(targetID string, snap *model.Snapshot) (*model.Snapshot, error) {
	dir := s.snapDir(targetID)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}

	hist, err := s.LoadHistory(targetID)
	if err != nil {
		return nil, err
	}

	var prev *model.Snapshot
	if len(hist) > 0 {
		last := hist[len(hist)-1]
		if last.Version != snap.Version {
			if p, perr := s.LoadSnapshotFile(filepath.Join(dir, last.File)); perr == nil {
				prev = p
			}
		} else if len(hist) > 1 {
			secondLast := hist[len(hist)-2]
			if p, perr := s.LoadSnapshotFile(filepath.Join(dir, secondLast.File)); perr == nil {
				prev = p
			}
		}
	}

	fname := SafeFilename(snap.Version) + ".json"
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, fname), append(b, '\n'), 0644); err != nil {
		return nil, err
	}

	updated := false
	for i := range hist {
		if hist[i].Version == snap.Version {
			hist[i].File = fname
			hist[i].ScannedAt = snap.ScannedAt
			updated = true
			break
		}
	}
	if !updated {
		hist = append(hist, HistoryEntry{
			Version:   snap.Version,
			File:      fname,
			ScannedAt: snap.ScannedAt,
		})
	}

	hb, err := json.MarshalIndent(hist, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "history.json"), append(hb, '\n'), 0644); err != nil {
		return nil, err
	}
	return prev, nil
}

func DiffSlug(fromVer, toVer string) string {
	return SafeFilename(fromVer) + "__to__" + SafeFilename(toVer)
}

func (s *Store) SaveDiff(targetID string, rep *model.DiffReport, markdown string) (string, error) {
	dir := s.diffDir(targetID)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	slug := DiffSlug(rep.FromVersion, rep.ToVersion)
	jb, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, slug+".json"), append(jb, '\n'), 0644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, slug+".md"), []byte(markdown), 0644); err != nil {
		return "", err
	}
	return slug, nil
}

func (s *Store) LoadAllDiffs() ([]StoredDiff, error) {
	diffsRoot := filepath.Join(s.Root, "diffs")
	targets, err := os.ReadDir(diffsRoot)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var out []StoredDiff
	for _, t := range targets {
		if !t.IsDir() {
			continue
		}
		targetID := t.Name()
		entries, err := os.ReadDir(filepath.Join(diffsRoot, targetID))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			slug := strings.TrimSuffix(e.Name(), ".json")
			b, err := os.ReadFile(filepath.Join(diffsRoot, targetID, e.Name()))
			if err != nil {
				continue
			}
			var rep model.DiffReport
			if err := json.Unmarshal(b, &rep); err != nil {
				continue
			}
			mdBytes, _ := os.ReadFile(filepath.Join(diffsRoot, targetID, slug+".md"))
			out = append(out, StoredDiff{
				TargetID: targetID,
				Slug:     slug,
				Report:   &rep,
				Markdown: string(mdBytes),
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		ti := out[i].Report.PublishedAt
		if ti.IsZero() {
			ti = out[i].Report.GeneratedAt
		}
		tj := out[j].Report.PublishedAt
		if tj.IsZero() {
			tj = out[j].Report.GeneratedAt
		}
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		if !out[i].Report.GeneratedAt.Equal(out[j].Report.GeneratedAt) {
			return out[i].Report.GeneratedAt.After(out[j].Report.GeneratedAt)
		}
		return fmt.Sprintf("%s/%s", out[i].TargetID, out[i].Slug) > fmt.Sprintf("%s/%s", out[j].TargetID, out[j].Slug)
	})
	return out, nil
}

func (s *Store) LoadLatestSnapshots() (map[string]*model.Snapshot, error) {
	snapsRoot := filepath.Join(s.Root, "snapshots")
	targets, err := os.ReadDir(snapsRoot)
	if os.IsNotExist(err) {
		return map[string]*model.Snapshot{}, nil
	}
	if err != nil {
		return nil, err
	}
	res := make(map[string]*model.Snapshot)
	for _, t := range targets {
		if !t.IsDir() {
			continue
		}
		if snap, err := s.LatestSnapshot(t.Name()); err == nil && snap != nil {
			res[t.Name()] = snap
		}
	}
	return res, nil
}

// LoadTargetSnapshots returns all recorded snapshots for targetID in chronological history order.
func (s *Store) LoadTargetSnapshots(targetID string) ([]*model.Snapshot, error) {
	hist, err := s.LoadHistory(targetID)
	if err != nil || len(hist) == 0 {
		return nil, err
	}
	dir := s.snapDir(targetID)
	out := make([]*model.Snapshot, 0, len(hist))
	for _, h := range hist {
		snap, err := s.LoadSnapshotFile(filepath.Join(dir, h.File))
		if err != nil {
			continue
		}
		out = append(out, snap)
	}
	return out, nil
}

func (s *Store) LoadHealth() (*model.HealthReport, error) {
	p := filepath.Join(s.Root, "health.json")
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return &model.HealthReport{Targets: map[string]model.TargetHealth{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var h model.HealthReport
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	if h.Targets == nil {
		h.Targets = map[string]model.TargetHealth{}
	}
	return &h, nil
}

func (s *Store) SaveHealth(h *model.HealthReport) error {
	if err := os.MkdirAll(s.Root, 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Root, "health.json"), append(b, '\n'), 0644)
}
