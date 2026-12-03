// Package memory is the in-memory Repository driver. It is the default
// backend for tests and single-process deployments, and the reference
// implementation the conformance suite pins every other driver against.
package memory

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elloloop/workspace/internal/service"
	"github.com/elloloop/workspace/pkg/authz"
)

// Store is a goroutine-safe in-memory Repository. Product data is keyed by the
// (project, tenant) scope; projects themselves are global configuration.
type Store struct {
	mu sync.RWMutex

	projects    map[string]service.Project                              // id → project (global)
	workspaces  map[string]map[string]service.Workspace                 // scope → id → ws
	memberships map[string]map[string]map[string]service.Membership     // scope → ws → user → m
	invitations map[string]map[string]service.Invitation                // scope → id → inv
	groups      map[string]map[string]service.Group                     // scope → id → g
	enrollments map[string]map[string]map[string]service.Enrollment     // scope → group → memberKey → e
	seatLimits  map[string]map[string]int                               // scope → sku → limit
	seatAssigns map[string]map[string]map[string]service.SeatAssignment // scope → sku → user → a
	tuples      map[string]map[string]authz.Tuple                       // scope → tupleKey → tuple
	seqs        map[string]int64                                        // scope → monotonic write sequence
	upgrades    map[string]bool                                         // applied ProjectUpgrade markers
	credentials map[string]service.ProjectCredential                    // digest → project credential
}

// New returns an empty Store.
func New() *Store {
	return &Store{
		projects:    map[string]service.Project{},
		workspaces:  map[string]map[string]service.Workspace{},
		memberships: map[string]map[string]map[string]service.Membership{},
		invitations: map[string]map[string]service.Invitation{},
		groups:      map[string]map[string]service.Group{},
		enrollments: map[string]map[string]map[string]service.Enrollment{},
		seatLimits:  map[string]map[string]int{},
		seatAssigns: map[string]map[string]map[string]service.SeatAssignment{},
		tuples:      map[string]map[string]authz.Tuple{},
		seqs:        map[string]int64{},
		upgrades:    map[string]bool{},
		credentials: map[string]service.ProjectCredential{},
	}
}

var _ service.Repository = (*Store)(nil)

// scope is the data-isolation key: a project and a tenant within it, joined by a
// NUL. This is unambiguous ONLY because project_id/tenant_id are guaranteed
// control-char-free (NUL included) — the connect handler rejects any control
// char at ingress (validateScopeIDs in acting/scope), and internal callers use
// server-controlled ids. Without that invariant a NUL inside an id could forge
// the separator and alias scopes (e.g. ("a","b\x00c") vs ("a\x00b","c")), and
// the project-prefix scans below (DeleteAllSubjectTuplesInProject etc.) and
// tenantOfScope rely on the single-separator structure. Do not feed unvalidated
// ids here.
func scope(projectID, tenantID string) string { return projectID + "\x00" + tenantID }

// ── tuple keys ────────────────────────────────────────────────────────────

// part length-prefixes a single component as "<len>:<value>" so concatenating
// parts is collision-free regardless of the value's contents: no choice of
// separators or values (including '/' and '|', which are legitimate in
// object_ids such as "folder/doc") can make two distinct field sequences encode
// to the same key. The length prefix makes the encoding self-delimiting.
func part(s string) string {
	return strconv.Itoa(len(s)) + ":" + s
}

func subjectKey(s authz.Subject) string {
	switch {
	case s.Wildcard:
		return "w"
	case s.Set != nil:
		return "s" + part(s.Set.Namespace) + part(s.Set.ObjectID) + part(s.Set.Relation)
	default:
		return "u" + part(s.UserID)
	}
}

func tupleKey(t authz.Tuple) string {
	return part(t.Namespace) + part(t.ObjectID) + part(t.Relation) + part(subjectKey(t.Subject))
}

// ── projects ──────────────────────────────────────────────────────────────

func (s *Store) CreateProject(_ context.Context, p *service.Project) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.projects[p.ID]; ok {
		return service.ErrAlreadyExists
	}
	s.projects[p.ID] = *p
	return nil
}

func (s *Store) GetProject(_ context.Context, id string) (*service.Project, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.projects[id]; ok {
		cp := p
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) UpdateProject(_ context.Context, p *service.Project) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.projects[p.ID]; !ok {
		return service.ErrNotFound
	}
	s.projects[p.ID] = *p
	return nil
}

func (s *Store) ApplyProjectUpgrade(_ context.Context, u service.ProjectUpgrade, now time.Time) ([]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upgrades[u.Marker] {
		return nil, false, nil
	}
	s.upgrades[u.Marker] = true
	if u.RegisterDiscovered {
		for _, id := range s.dataProjectIDsLocked() {
			if _, ok := s.projects[id]; !ok {
				s.projects[id] = service.Project{ID: id, Name: id, Status: service.ProjectActive, CreatedAt: now, UpdatedAt: now}
			}
		}
	}
	ids := make([]string, 0, len(s.projects))
	for id := range s.projects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var changed []string
	for _, id := range ids {
		p := s.projects[id]
		if u.Apply(&p) {
			p.UpdatedAt = now
			s.projects[id] = p
			changed = append(changed, id)
		}
	}
	return changed, true, nil
}

// CreateProjectCredential implements service.Repository.
func (s *Store) CreateProjectCredential(_ context.Context, c *service.ProjectCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createCredentialLocked(c)
}

func (s *Store) createCredentialLocked(c *service.ProjectCredential) error {
	if c.ProjectID == "" {
		return fmt.Errorf("%w: a project credential needs a project", service.ErrInvalidArgument)
	}
	if _, ok := s.credentials[c.Digest]; ok {
		return service.ErrAlreadyExists
	}
	if s.credentialIDTakenLocked(c.ID) {
		return service.ErrAlreadyExists
	}
	s.credentials[c.Digest] = *c
	return nil
}

func (s *Store) credentialIDTakenLocked(id string) bool {
	for _, existing := range s.credentials {
		if existing.ID == id {
			return true
		}
	}
	return false
}

// GetProjectCredentialByDigest implements service.Repository.
func (s *Store) GetProjectCredentialByDigest(_ context.Context, digest string) (*service.ProjectCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.credentials[digest]
	if !ok {
		return nil, service.ErrNotFound
	}
	return &c, nil
}

// ListProjectCredentials implements service.Repository.
func (s *Store) ListProjectCredentials(_ context.Context, projectID string) ([]*service.ProjectCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*service.ProjectCredential{}
	for _, c := range s.credentials {
		if c.ProjectID == projectID {
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// credentialDigestLocked finds the digest of the project's credential id. The
// caller holds mu.
func (s *Store) credentialDigestLocked(projectID, id string) (string, bool) {
	for digest, c := range s.credentials {
		if c.ProjectID == projectID && c.ID == id {
			return digest, true
		}
	}
	return "", false
}

// activeCredentialLocked finds the digest of the project's credential id,
// requiring it to be active at now: ErrNotFound if the project has no such
// credential, ErrFailedPrecondition if it has ended. The caller holds mu.
func (s *Store) activeCredentialLocked(projectID, id string, now time.Time) (string, error) {
	digest, ok := s.credentialDigestLocked(projectID, id)
	if !ok {
		return "", service.ErrNotFound
	}
	if end := s.credentials[digest].ExpiresAt; !end.IsZero() && !now.Before(end) {
		return "", fmt.Errorf("%w: credential %s has ended", service.ErrFailedPrecondition, id)
	}
	return digest, nil
}

// RotateProjectCredential implements service.Repository.
func (s *Store) RotateProjectCredential(_ context.Context, projectID, id string, now, expiresAt time.Time, next *service.ProjectCredential) (*service.ProjectCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	digest, err := s.activeCredentialLocked(projectID, id, now)
	if err != nil {
		return nil, err
	}
	if err := s.createCredentialLocked(next); err != nil {
		return nil, err
	}
	old := s.credentials[digest]
	if old.ExpiresAt.IsZero() || expiresAt.Before(old.ExpiresAt) {
		old.ExpiresAt = expiresAt
	}
	s.credentials[digest] = old
	return &old, nil
}

// ExpireProjectCredential implements service.Repository.
func (s *Store) ExpireProjectCredential(_ context.Context, projectID, id string, at time.Time) (*service.ProjectCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	digest, err := s.activeCredentialLocked(projectID, id, at)
	if err != nil {
		return nil, err
	}
	c := s.credentials[digest]
	c.ExpiresAt = at
	s.credentials[digest] = c
	return &c, nil
}

// ImportProjectCredentials implements service.Repository.
func (s *Store) ImportProjectCredentials(_ context.Context, marker string, creds []*service.ProjectCredential, _ time.Time) ([]*service.ProjectCredential, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upgrades[marker] {
		return nil, false, nil
	}
	// Check the whole batch before storing any of it: the import is atomic.
	digests, ids := map[string]bool{}, map[string]bool{}
	imported := []*service.ProjectCredential{}
	for _, c := range creds {
		if c.ProjectID == "" {
			return nil, false, fmt.Errorf("%w: a project credential needs a project", service.ErrInvalidArgument)
		}
		if _, stored := s.credentials[c.Digest]; stored || digests[c.Digest] {
			continue
		}
		if ids[c.ID] || s.credentialIDTakenLocked(c.ID) {
			return nil, false, service.ErrAlreadyExists
		}
		digests[c.Digest], ids[c.ID] = true, true
		imported = append(imported, c)
	}
	for _, c := range imported {
		s.credentials[c.Digest] = *c
	}
	s.upgrades[marker] = true
	return imported, true, nil
}

// dataProjectIDsLocked returns every project id that holds any row, with or
// without a project registration. The caller holds mu.
func (s *Store) dataProjectIDsLocked() []string {
	seen := map[string]bool{}
	add := func(sk string) { seen[projectOfScope(sk)] = true }
	for sk := range s.workspaces {
		add(sk)
	}
	for sk := range s.memberships {
		add(sk)
	}
	for sk := range s.invitations {
		add(sk)
	}
	for sk := range s.groups {
		add(sk)
	}
	for sk := range s.enrollments {
		add(sk)
	}
	for sk := range s.seatLimits {
		add(sk)
	}
	for sk := range s.seatAssigns {
		add(sk)
	}
	for sk := range s.tuples {
		add(sk)
	}
	for sk := range s.seqs {
		add(sk)
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *Store) ListProjects(_ context.Context) ([]*service.Project, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*service.Project, 0, len(s.projects))
	for _, p := range s.projects {
		cp := p
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ── relation tuples ───────────────────────────────────────────────────────

func (s *Store) WriteTuples(_ context.Context, projectID, tenantID string, inserts, deletes []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeTuplesLocked(projectID, tenantID, inserts, deletes)
	return nil
}

// ConsistencyToken returns the shard's current monotonic write sequence.
func (s *Store) ConsistencyToken(_ context.Context, projectID, tenantID string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seqs[scope(projectID, tenantID)], nil
}

// writeTuplesLocked applies tuple deletes then inserts. The caller holds s.mu.
func (s *Store) writeTuplesLocked(projectID, tenantID string, inserts, deletes []authz.Tuple) {
	sk := scope(projectID, tenantID)
	m := s.tuples[sk]
	if m == nil {
		m = map[string]authz.Tuple{}
		s.tuples[sk] = m
	}
	for _, t := range deletes {
		delete(m, tupleKey(t))
	}
	for _, t := range inserts {
		m[tupleKey(t)] = t
	}
	// Advance the shard's consistency sequence for ANY tuple mutation (every
	// atomic membership/seat/enrollment write routes through here), so the
	// read-after-write contract covers them, not just the standalone WriteTuples.
	s.seqs[sk]++
}

func (s *Store) ListSubjects(_ context.Context, projectID, tenantID, namespace, objectID, relation string) ([]authz.Subject, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	var out []authz.Subject
	for _, t := range s.tuples[scope(projectID, tenantID)] {
		if t.Namespace == namespace && t.ObjectID == objectID && t.Relation == relation && t.ActiveAt(now) {
			out = append(out, t.Subject)
		}
	}
	return out, nil
}

func (s *Store) ListObjectIDs(_ context.Context, projectID, tenantID, namespace string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	seen := map[string]bool{}
	var out []string
	for _, t := range s.tuples[scope(projectID, tenantID)] {
		if t.Namespace == namespace && t.ActiveAt(now) && !seen[t.ObjectID] {
			seen[t.ObjectID] = true
			out = append(out, t.ObjectID)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) ReadTuples(_ context.Context, projectID, tenantID string, f service.TupleFilter) ([]authz.Tuple, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	var out []authz.Tuple
	for _, t := range s.tuples[scope(projectID, tenantID)] {
		if !t.ActiveAt(now) {
			continue
		}
		if f.Namespace != "" && t.Namespace != f.Namespace {
			continue
		}
		if f.ObjectID != "" && t.ObjectID != f.ObjectID {
			continue
		}
		if f.Relation != "" && t.Relation != f.Relation {
			continue
		}
		if f.SubjectUserID != "" && t.Subject.UserID != f.SubjectUserID {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return tupleKey(out[i]) < tupleKey(out[j]) })
	return out, nil
}

func (s *Store) DeleteAllSubjectTuplesInProject(_ context.Context, projectID, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := projectID + "\x00" // every (project, tenant) scope for this project
	n := 0
	for sk, m := range s.tuples {
		if !strings.HasPrefix(sk, prefix) {
			continue
		}
		for k, t := range m {
			if t.Subject.Set == nil && !t.Subject.Wildcard && t.Subject.UserID == userID {
				delete(m, k)
				n++
			}
		}
	}
	// Reclaim the user's seat assignments across all tenants/skus of the project,
	// mirroring the tuple scope, so deprovisioning frees paid seats and leaves no
	// entitlement residue.
	for sk, bySKU := range s.seatAssigns {
		if !strings.HasPrefix(sk, prefix) {
			continue
		}
		for _, byUser := range bySKU {
			delete(byUser, userID)
		}
	}
	return n, nil
}

// projectOfScope extracts the project from a "projectID\x00tenantID" scope key.
func projectOfScope(sk string) string {
	project, _, _ := strings.Cut(sk, "\x00")
	return project
}

// tenantOfScope extracts the tenant from a "projectID\x00tenantID" scope key.
func tenantOfScope(sk string) string {
	if i := strings.IndexByte(sk, '\x00'); i >= 0 {
		return sk[i+1:]
	}
	return ""
}

func (s *Store) ListSubjectTuplesInProject(_ context.Context, projectID, userID string) ([]service.TupleAt, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	prefix := projectID + "\x00"
	var out []service.TupleAt
	for sk, m := range s.tuples {
		if !strings.HasPrefix(sk, prefix) {
			continue
		}
		for _, t := range m {
			if t.Subject.Set == nil && !t.Subject.Wildcard && t.Subject.UserID == userID && t.ActiveAt(now) {
				out = append(out, service.TupleAt{TenantID: tenantOfScope(sk), Tuple: t})
			}
		}
	}
	sortTupleAt(out)
	return out, nil
}

func (s *Store) ListTuplesForSubjectSetsInProject(_ context.Context, projectID string, sets []authz.SubjectSet) ([]service.TupleAt, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(sets) == 0 {
		return nil, nil
	}
	want := make(map[authz.SubjectSet]bool, len(sets))
	for _, st := range sets {
		want[st] = true
	}
	now := time.Now()
	prefix := projectID + "\x00"
	var out []service.TupleAt
	for sk, m := range s.tuples {
		if !strings.HasPrefix(sk, prefix) {
			continue
		}
		for _, t := range m {
			if t.Subject.Set != nil && want[*t.Subject.Set] && t.ActiveAt(now) {
				out = append(out, service.TupleAt{TenantID: tenantOfScope(sk), Tuple: t})
			}
		}
	}
	sortTupleAt(out)
	return out, nil
}

func sortTupleAt(ts []service.TupleAt) {
	sort.Slice(ts, func(i, j int) bool {
		if ts[i].TenantID != ts[j].TenantID {
			return ts[i].TenantID < ts[j].TenantID
		}
		return tupleKey(ts[i].Tuple) < tupleKey(ts[j].Tuple)
	})
}

// ── workspaces ────────────────────────────────────────────────────────────

func (s *Store) CreateWorkspace(_ context.Context, w *service.Workspace) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(w.ProjectID, w.TenantID)
	byID := s.workspaces[sk]
	if byID == nil {
		byID = map[string]service.Workspace{}
		s.workspaces[sk] = byID
	}
	if _, ok := byID[w.ID]; ok {
		return service.ErrAlreadyExists
	}
	if w.Type == service.TypePersonal {
		for _, ex := range byID {
			if ex.Type == service.TypePersonal && ex.OwnerUserID == w.OwnerUserID {
				return service.ErrAlreadyExists
			}
		}
	}
	byID[w.ID] = *w
	return nil
}

func (s *Store) GetWorkspace(_ context.Context, projectID, tenantID, id string) (*service.Workspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if w, ok := s.workspaces[scope(projectID, tenantID)][id]; ok {
		cp := w
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) UpdateWorkspace(_ context.Context, w *service.Workspace) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(w.ProjectID, w.TenantID)
	if _, ok := s.workspaces[sk][w.ID]; !ok {
		return service.ErrNotFound
	}
	s.workspaces[sk][w.ID] = *w
	return nil
}

func (s *Store) DeleteWorkspace(_ context.Context, projectID, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(projectID, tenantID)
	if _, ok := s.workspaces[sk][id]; !ok {
		return service.ErrNotFound
	}
	delete(s.workspaces[sk], id)
	delete(s.memberships[sk], id)
	for k, t := range s.tuples[sk] {
		if t.Namespace == "workspace" && t.ObjectID == id {
			delete(s.tuples[sk], k)
		}
	}
	for k, inv := range s.invitations[sk] {
		if inv.WorkspaceID == id {
			delete(s.invitations[sk], k)
		}
	}
	s.seqs[sk]++ // a cascade delete is a tuple mutation; advance the seq
	return nil
}

func (s *Store) PersonalWorkspace(_ context.Context, projectID, tenantID, userID string) (*service.Workspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, w := range s.workspaces[scope(projectID, tenantID)] {
		if w.Type == service.TypePersonal && w.OwnerUserID == userID {
			cp := w
			return &cp, nil
		}
	}
	return nil, service.ErrNotFound
}

func (s *Store) WorkspacesForUser(_ context.Context, projectID, tenantID, userID string) ([]*service.Workspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sk := scope(projectID, tenantID)
	var out []*service.Workspace
	for wsID, byUser := range s.memberships[sk] {
		m, ok := byUser[userID]
		if !ok || m.Status != service.StatusActive {
			continue
		}
		if w, ok := s.workspaces[sk][wsID]; ok {
			cp := w
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ── memberships ───────────────────────────────────────────────────────────

func (s *Store) PutMembership(_ context.Context, m *service.Membership) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putMembershipLocked(m)
	return nil
}

// putMembershipLocked upserts the membership row. The caller holds s.mu.
func (s *Store) putMembershipLocked(m *service.Membership) {
	sk := scope(m.ProjectID, m.TenantID)
	byWs := s.memberships[sk]
	if byWs == nil {
		byWs = map[string]map[string]service.Membership{}
		s.memberships[sk] = byWs
	}
	byUser := byWs[m.WorkspaceID]
	if byUser == nil {
		byUser = map[string]service.Membership{}
		byWs[m.WorkspaceID] = byUser
	}
	byUser[m.UserID] = *m
}

// PutMembershipAndTuples upserts the membership and applies the tuple writes
// atomically under a single lock.
func (s *Store) PutMembershipAndTuples(_ context.Context, m *service.Membership, inserts, deletes []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putMembershipLocked(m)
	s.writeTuplesLocked(m.ProjectID, m.TenantID, inserts, deletes)
	return nil
}

// DeleteMembershipAndTuples deletes the membership row and the given tuples
// atomically under a single lock; ErrNotFound leaves both untouched.
func (s *Store) DeleteMembershipAndTuples(_ context.Context, projectID, tenantID, workspaceID, userID string, deletes []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.deleteMembershipLocked(projectID, tenantID, workspaceID, userID); err != nil {
		return err
	}
	s.writeTuplesLocked(projectID, tenantID, nil, deletes)
	return nil
}

func (s *Store) GetMembership(_ context.Context, projectID, tenantID, workspaceID, userID string) (*service.Membership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m, ok := s.memberships[scope(projectID, tenantID)][workspaceID][userID]; ok {
		cp := m
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) ListMembers(_ context.Context, projectID, tenantID, workspaceID string) ([]*service.Membership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*service.Membership
	for _, m := range s.memberships[scope(projectID, tenantID)][workspaceID] {
		cp := m
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].UserID < out[j].UserID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) DeleteMembership(_ context.Context, projectID, tenantID, workspaceID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteMembershipLocked(projectID, tenantID, workspaceID, userID)
}

// deleteMembershipLocked removes the membership row. The caller holds s.mu.
func (s *Store) deleteMembershipLocked(projectID, tenantID, workspaceID, userID string) error {
	sk := scope(projectID, tenantID)
	if _, ok := s.memberships[sk][workspaceID][userID]; !ok {
		return service.ErrNotFound
	}
	delete(s.memberships[sk][workspaceID], userID)
	return nil
}

// ── invitations ───────────────────────────────────────────────────────────

func (s *Store) CreateInvitation(_ context.Context, inv *service.Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(inv.ProjectID, inv.TenantID)
	byID := s.invitations[sk]
	if byID == nil {
		byID = map[string]service.Invitation{}
		s.invitations[sk] = byID
	}
	if _, ok := byID[inv.ID]; ok {
		return service.ErrAlreadyExists
	}
	byID[inv.ID] = *inv
	return nil
}

func (s *Store) GetInvitation(_ context.Context, projectID, tenantID, id string) (*service.Invitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if inv, ok := s.invitations[scope(projectID, tenantID)][id]; ok {
		cp := inv
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) GetInvitationByTokenHash(_ context.Context, projectID, tenantID, tokenHash string) (*service.Invitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, inv := range s.invitations[scope(projectID, tenantID)] {
		if inv.TokenHash == tokenHash {
			cp := inv
			return &cp, nil
		}
	}
	return nil, service.ErrNotFound
}

func (s *Store) UpdateInvitation(_ context.Context, inv *service.Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(inv.ProjectID, inv.TenantID)
	if _, ok := s.invitations[sk][inv.ID]; !ok {
		return service.ErrNotFound
	}
	s.invitations[sk][inv.ID] = *inv
	return nil
}

func (s *Store) ListInvitations(_ context.Context, projectID, tenantID, workspaceID string) ([]*service.Invitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*service.Invitation
	for _, inv := range s.invitations[scope(projectID, tenantID)] {
		if inv.WorkspaceID == workspaceID {
			cp := inv
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ── groups ────────────────────────────────────────────────────────────────

func (s *Store) CreateGroup(_ context.Context, g *service.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(g.ProjectID, g.TenantID)
	byID := s.groups[sk]
	if byID == nil {
		byID = map[string]service.Group{}
		s.groups[sk] = byID
	}
	if _, ok := byID[g.ID]; ok {
		return service.ErrAlreadyExists
	}
	byID[g.ID] = *g
	return nil
}

func (s *Store) GetGroup(_ context.Context, projectID, tenantID, id string) (*service.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if g, ok := s.groups[scope(projectID, tenantID)][id]; ok {
		cp := g
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) ListGroups(_ context.Context, projectID, tenantID, workspaceID string) ([]*service.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*service.Group
	for _, g := range s.groups[scope(projectID, tenantID)] {
		if workspaceID != "" && g.WorkspaceID != workspaceID {
			continue
		}
		cp := g
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) DeleteGroup(_ context.Context, projectID, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(projectID, tenantID)
	if _, ok := s.groups[sk][id]; !ok {
		return service.ErrNotFound
	}
	delete(s.groups[sk], id)
	delete(s.enrollments[sk], id)
	for k, t := range s.tuples[sk] {
		if t.Namespace == "group" && t.ObjectID == id {
			delete(s.tuples[sk], k)
		}
	}
	s.seqs[sk]++ // a cascade delete is a tuple mutation; advance the seq
	return nil
}

// ── enrollments ─────────────────────────────────────────────────────────────

func (s *Store) SetEnrollmentAndTuples(_ context.Context, e *service.Enrollment, inserts, deletes []authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(e.ProjectID, e.TenantID)
	byGroup := s.enrollments[sk]
	if byGroup == nil {
		byGroup = map[string]map[string]service.Enrollment{}
		s.enrollments[sk] = byGroup
	}
	byMember := byGroup[e.GroupID]
	if byMember == nil {
		byMember = map[string]service.Enrollment{}
		byGroup[e.GroupID] = byMember
	}
	kind, id := service.MemberKey(e.Member)
	byMember[kind+":"+id] = *e
	s.writeTuplesLocked(e.ProjectID, e.TenantID, inserts, deletes)
	return nil
}

func (s *Store) GetEnrollment(_ context.Context, projectID, tenantID, groupID string, member service.GroupMember) (*service.Enrollment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	kind, id := service.MemberKey(member)
	if e, ok := s.enrollments[scope(projectID, tenantID)][groupID][kind+":"+id]; ok {
		cp := e
		return &cp, nil
	}
	return nil, service.ErrNotFound
}

func (s *Store) ListEnrollments(_ context.Context, projectID, tenantID, groupID string) ([]*service.Enrollment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*service.Enrollment
	for _, e := range s.enrollments[scope(projectID, tenantID)][groupID] {
		cp := e
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			ki, ii := service.MemberKey(out[i].Member)
			kj, ij := service.MemberKey(out[j].Member)
			return ki+":"+ii < kj+":"+ij
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ── seats (license/entitlement counting) ────────────────────────────────────

func (s *Store) SetSeatLimit(_ context.Context, projectID, tenantID, sku string, limit *int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(projectID, tenantID)
	if limit == nil {
		// Clear the cap → unlimited.
		delete(s.seatLimits[sk], sku)
		return nil
	}
	if s.seatLimits[sk] == nil {
		s.seatLimits[sk] = map[string]int{}
	}
	s.seatLimits[sk][sku] = *limit
	return nil
}

// seatUsageLocked returns the current count, the configured limit, and whether a
// limit is configured. The caller holds s.mu.
func (s *Store) seatUsageLocked(sk, sku string) (used, limit int, limited bool) {
	used = len(s.seatAssigns[sk][sku])
	limit, limited = s.seatLimits[sk][sku]
	return used, limit, limited
}

func (s *Store) GetSeatUsage(_ context.Context, projectID, tenantID, sku string) (service.SeatUsage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	used, limit, limited := s.seatUsageLocked(scope(projectID, tenantID), sku)
	return service.SeatUsage{SKU: sku, Used: used, Limit: limit, Limited: limited}, nil
}

func (s *Store) AssignSeatAndTuple(_ context.Context, a *service.SeatAssignment, tuple authz.Tuple) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(a.ProjectID, a.TenantID)
	if s.seatAssigns[sk] == nil {
		s.seatAssigns[sk] = map[string]map[string]service.SeatAssignment{}
	}
	if s.seatAssigns[sk][a.SKU] == nil {
		s.seatAssigns[sk][a.SKU] = map[string]service.SeatAssignment{}
	}
	// Idempotent: an already-seated user consumes no extra seat. Self-heal the
	// backing tuple (re-assert) so a counted seat whose tuple was deleted
	// out-of-band converges back to granting access.
	if _, ok := s.seatAssigns[sk][a.SKU][a.UserID]; ok {
		s.writeTuplesLocked(a.ProjectID, a.TenantID, []authz.Tuple{tuple}, nil)
		return true, nil
	}
	if used, limit, limited := s.seatUsageLocked(sk, a.SKU); limited && used >= limit {
		return false, service.ErrResourceExhausted
	}
	s.seatAssigns[sk][a.SKU][a.UserID] = *a
	s.writeTuplesLocked(a.ProjectID, a.TenantID, []authz.Tuple{tuple}, nil)
	return false, nil
}

func (s *Store) RevokeSeatAndTuple(_ context.Context, projectID, tenantID, sku, userID string, tuple authz.Tuple) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := scope(projectID, tenantID)
	delete(s.seatAssigns[sk][sku], userID)
	s.writeTuplesLocked(projectID, tenantID, nil, []authz.Tuple{tuple})
	return nil
}

func (s *Store) ListSeats(_ context.Context, projectID, tenantID, sku string) ([]*service.SeatAssignment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*service.SeatAssignment
	for _, a := range s.seatAssigns[scope(projectID, tenantID)][sku] {
		cp := a
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AssignedAt.Equal(out[j].AssignedAt) {
			return out[i].UserID < out[j].UserID
		}
		return out[i].AssignedAt.Before(out[j].AssignedAt)
	})
	return out, nil
}
