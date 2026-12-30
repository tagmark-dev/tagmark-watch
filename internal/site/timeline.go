package site

import (
	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

type TimelineEntry struct {
	Name          string
	Level         string // "sensitive" or "standard"
	FirstObserved string
	LastObserved  string
	RemovedIn     string // empty if currently active
	Active        bool
}

type TargetHistory struct {
	SnapshotCount    int
	FirstVersion     string
	CapTimeline      []TimelineEntry
	CapFirstSeen     map[string]string
	SignalFirstSeen  map[string]string
	EndpointFirstSee map[string]string
}

// BuildTargetHistory walks chronological snapshots for a target to determine when
// each capability, system signal, and API endpoint was first observed or removed.
func BuildTargetHistory(snaps []*model.Snapshot) TargetHistory {
	h := TargetHistory{
		SnapshotCount:    len(snaps),
		CapFirstSeen:     make(map[string]string),
		SignalFirstSeen:  make(map[string]string),
		EndpointFirstSee: make(map[string]string),
	}
	if len(snaps) == 0 {
		return h
	}
	h.FirstVersion = snaps[0].Version

	type capTrack struct {
		name      string
		level     string
		first     string
		last      string
		removedIn string
		present   bool
	}
	capOrder := []string{}
	caps := map[string]*capTrack{}

	for _, snap := range snaps {
		curCaps := map[string]Capability{}
		for _, c := range BuildCapabilities(snap) {
			curCaps[c.Name] = c
			if _, ok := caps[c.Name]; !ok {
				caps[c.Name] = &capTrack{
					name:    c.Name,
					level:   c.Level,
					first:   snap.Version,
					last:    snap.Version,
					present: true,
				}
				capOrder = append(capOrder, c.Name)
				h.CapFirstSeen[c.Name] = snap.Version
			} else {
				ct := caps[c.Name]
				ct.last = snap.Version
				ct.removedIn = ""
				ct.present = true
			}
		}
		for name, ct := range caps {
			if _, ok := curCaps[name]; !ok && ct.present {
				ct.present = false
				ct.removedIn = snap.Version
			}
		}

		for _, r := range snap.ReconSignals {
			if _, ok := h.SignalFirstSeen[r.Signal]; !ok {
				h.SignalFirstSeen[r.Signal] = snap.Version
			}
		}
		for _, ep := range CleanEndpoints(snap.Endpoints) {
			if _, ok := h.EndpointFirstSee[ep]; !ok {
				h.EndpointFirstSee[ep] = snap.Version
			}
		}
	}

	for _, name := range capOrder {
		ct := caps[name]
		h.CapTimeline = append(h.CapTimeline, TimelineEntry{
			Name:          ct.name,
			Level:         ct.level,
			FirstObserved: ct.first,
			LastObserved:  ct.last,
			RemovedIn:     ct.removedIn,
			Active:        ct.present,
		})
	}
	return h
}

type MatrixRow struct {
	Capability string
	Sensitive  bool
	Cells      []bool // aligned with MatrixData.Clients
	Count      int
}

type MatrixClient struct {
	ID             string
	Name           string
	Vendor         string
	Category       string
	Version        string
	TeamID         string
	OpaqueHighEnt  int
	SensitiveCount int
	PageURL        string
}

type MatrixData struct {
	Clients []MatrixClient
	Rows    []MatrixRow
}

var matrixCapabilities = []struct {
	name      string
	sensitive bool
}{
	{"Screen Recording", true},
	{"Control Other Apps (Apple Events)", true},
	{"Camera", true},
	{"Microphone & Audio Capture", true},
	{"Location", true},
	{"Photos Library", true},
	{"Calendars & Reminders", true},
	{"Disabled Library Validation", true},
	{"Local Network Access", false},
	{"User Folders (Desktop / Documents / Downloads)", false},
	{"Bluetooth", false},
	{"USB & Hardware Devices", false},
	{"Local Virtualization (VMs)", false},
}

// BuildClientMatrix constructs the cross-client capability matrix for matrix.html.
func BuildClientMatrix(summaries []TargetSummary) MatrixData {
	md := MatrixData{}
	capSets := make([]map[string]bool, 0, len(summaries))

	for _, ts := range summaries {
		mc := MatrixClient{
			ID:       ts.Config.ID,
			Name:     ts.Config.Name,
			Vendor:   ts.Config.Vendor,
			Category: ts.Config.Category,
			PageURL:  ts.TargetPageURL,
		}
		cset := map[string]bool{}
		if ts.Snapshot != nil {
			mc.Version = ts.Snapshot.Version
			mc.OpaqueHighEnt = ts.Snapshot.Stats.OpaqueHighEnt
			if ts.Snapshot.Signing != nil {
				mc.TeamID = ts.Snapshot.Signing.TeamID
			} else if ts.Snapshot.Entitlements != nil {
				mc.TeamID = ts.Snapshot.Entitlements["com.apple.developer.team-identifier"]
			}
			caps := BuildCapabilities(ts.Snapshot)
			mc.SensitiveCount = CountSensitiveCapabilities(caps)
			for _, c := range caps {
				cset[c.Name] = true
			}
		}
		md.Clients = append(md.Clients, mc)
		capSets = append(capSets, cset)
	}

	for _, def := range matrixCapabilities {
		row := MatrixRow{
			Capability: def.name,
			Sensitive:  def.sensitive,
			Cells:      make([]bool, len(capSets)),
		}
		for i, cset := range capSets {
			if cset[def.name] {
				row.Cells[i] = true
				row.Count++
			}
		}
		md.Rows = append(md.Rows, row)
	}
	return md
}
