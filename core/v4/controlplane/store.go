// Package controlplane provides persistent router inventory, authoritative
// compatibility decisions, gated install approvals, health tracking, and audit APIs.
package controlplane

import (
	"aegis-core/v4/compat"
	"aegis-core/v4/discovery"
	"aegis-core/v4/installplan"
	"aegis-core/v4/routerlifecycle"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// OwnerAuthorization binds an explicit owner approval to one exact plan digest.
type OwnerAuthorization struct {
	PlanDigest   string    `json:"plan_digest"`
	Actor        string    `json:"actor"`
	Confirmed    bool      `json:"confirmed"`
	AuthorizedAt time.Time `json:"authorized_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// InstallRecord tracks an installation or rollback attempt and its real outcome.
type InstallRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail"`
}

// RouterRecord stores complete discovery, compatibility, planning, health, and recovery state.
type RouterRecord struct {
	ID               string                                 `json:"id"`
	Address          string                                 `json:"address"`
	Identity         discovery.AggregatedIdentity           `json:"identity"`
	DiscoveryHistory []discovery.Observation                `json:"discovery_history"`
	Compatibility    compat.DecisionReport                  `json:"compatibility"`
	Plan             *installplan.AuthorizationPlan         `json:"plan,omitempty"`
	Authorization    *OwnerAuthorization                    `json:"authorization,omitempty"`
	InstallHistory   []InstallRecord                        `json:"install_history,omitempty"`
	Health           *routerlifecycle.HealthReport          `json:"health,omitempty"`
	HealthAssessment *routerlifecycle.HealthAssessment      `json:"health_assessment,omitempty"`
	Recovery         *routerlifecycle.RecoveryDocumentation `json:"recovery,omitempty"`
	UpdatedAt        time.Time                              `json:"updated_at"`
}

type persistedState struct {
	Version int                      `json:"version"`
	Routers map[string]*RouterRecord `json:"routers"`
}

type routerStore struct {
	mu      sync.Mutex
	path    string
	routers map[string]*RouterRecord
}

func openRouterStore(path string) (*routerStore, error) {
	s := &routerStore{path: path, routers: make(map[string]*RouterRecord)}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if len(raw) == 0 {
		return s, nil
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Version != 1 {
		return nil, errors.New("unsupported controlplane router store version")
	}
	if st.Routers != nil {
		s.routers = st.Routers
	}
	return s, nil
}

func (s *routerStore) list() []RouterRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RouterRecord, 0, len(s.routers))
	for _, r := range s.routers {
		out = append(out, cloneRecord(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *routerStore) get(id string) (RouterRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.routers[id]
	if !ok {
		return RouterRecord{}, false
	}
	return cloneRecord(r), true
}

func (s *routerStore) upsert(r RouterRecord) error {
	r.UpdatedAt = time.Now().UTC()
	cp := cloneRecord(&r)
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, had := s.routers[r.ID]
	s.routers[r.ID] = &cp
	if s.path != "" {
		if err := persistRouters(s.path, s.routers); err != nil {
			if had {
				s.routers[r.ID] = prev
			} else {
				delete(s.routers, r.ID)
			}
			return err
		}
	}
	return nil
}

func persistRouters(path string, routers map[string]*RouterRecord) error {
	payload, err := json.MarshalIndent(persistedState{Version: 1, Routers: routers}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".aegis-routers-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func cloneRecord(in *RouterRecord) RouterRecord {
	raw, _ := json.Marshal(in)
	var out RouterRecord
	_ = json.Unmarshal(raw, &out)
	return out
}
