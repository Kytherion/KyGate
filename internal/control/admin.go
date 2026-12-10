package control

// The admin API (GV-1, AC-4, AC-5): the hierarchy, virtual keys,
// provider keys, and policy files, written behind the admin token on the
// console's own port. It serves the command line, scripts, and the console's
// Administration page for signed-in roles (architecture §3.8). Every change is
// recorded in the audit trail of administration, in the same transaction as
// the change: both are kept, or neither (GV-3).
// A provider key is accepted, sealed, and never returned or recorded.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Kytherion/KyGate/internal/identity"
	"github.com/Kytherion/KyGate/internal/policy"
	"github.com/Kytherion/KyGate/internal/store"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validName(kind, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("a %s name is 1 to 64 letters, digits, dots, dashes, or underscores, starting with a letter or digit", kind)
	}
	return nil
}

// adminRoutes adds the write API to the authenticated mux.
func (c *Console) adminRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/admin/hierarchy", c.adminHierarchy)
	api.HandleFunc("POST /api/v1/admin/teams", c.adminCreateTeam)
	api.HandleFunc("DELETE /api/v1/admin/teams/{name}", c.adminDeleteTeam)
	api.HandleFunc("POST /api/v1/admin/projects", c.adminCreateProject)
	api.HandleFunc("DELETE /api/v1/admin/projects/{name}", c.adminDeleteProject)
	api.HandleFunc("POST /api/v1/admin/keys", c.adminCreateKey)
	api.HandleFunc("POST /api/v1/admin/keys/{name}/revoke", c.adminRevokeKey)
	api.HandleFunc("PUT /api/v1/admin/keys/{name}/project", c.adminMoveKey)
	api.HandleFunc("POST /api/v1/admin/providers", c.adminAddProvider)
	api.HandleFunc("DELETE /api/v1/admin/providers/{name}", c.adminDeleteProvider)
	api.HandleFunc("PUT /api/v1/admin/providers/{name}/region", c.adminProviderRegion)
	api.HandleFunc("GET /api/v1/admin/policies", c.adminPolicies)
	api.HandleFunc("GET /api/v1/admin/policies/{id}", c.adminGetPolicy)
	api.HandleFunc("PUT /api/v1/admin/policies/{id}", c.adminPutPolicy)
	api.HandleFunc("DELETE /api/v1/admin/policies/{id}", c.adminDeletePolicy)
	api.HandleFunc("GET /api/v1/admin/log", c.adminLog)
	api.HandleFunc("GET /api/v1/admin/users", c.adminUsers)
	api.HandleFunc("PUT /api/v1/admin/users/{email}", c.adminPutUser)
	api.HandleFunc("DELETE /api/v1/admin/users/{email}", c.adminDeleteUser)
	c.dataRoutes(api)
	c.userRoutes(api)
	c.auditRoutes(api)
}

// notRecorded is a change undone because its record in the audit trail could
// not be written: a change is kept with its record, or not at all (GV-3).
type notRecorded struct{ err error }

func (e notRecorded) Error() string {
	return "nothing was changed: the change could not be recorded in the audit trail: " + e.err.Error()
}

func (e notRecorded) Unwrap() error { return e.err }

// atomically makes a change and its record in one transaction of the
// configuration store. change makes every store call with the context it
// receives and records the change with record or recordData. A failed commit
// keeps nothing and counts as a record that could not be written.
func (c *Console) atomically(r *http.Request, change func(ctx context.Context) error) error {
	var changeErr error
	var done []string
	ctx := context.WithValue(r.Context(), recordedKey{}, &done)
	err := c.Config.Atomically(ctx, func(ctx context.Context) error {
		changeErr = change(ctx)
		return changeErr
	})
	if err != nil && changeErr == nil {
		return notRecorded{err}
	}
	if err == nil && c.Logf != nil {
		for _, d := range done {
			c.Logf("admin: %s", d)
		}
	}
	return err
}

// recordedKey holds the actions recorded in a transaction of atomically,
// logged once it commits.
type recordedKey struct{}

// record records an administrator's action in the transaction ctx carries
// (atomically). Its error, a notRecorded, undoes the change.
func (c *Console) record(ctx context.Context, r *http.Request, action, target, detail string) error {
	return c.recordData(ctx, r, action, target, detail, "")
}

// recordData records an action with machine-readable data for the audit
// ledger, such as a purge's filter.
func (c *Console) recordData(ctx context.Context, r *http.Request, action, target, detail, data string) error {
	if err := c.Config.RecordAdmin(ctx, c.action(r, action, target, detail, data)); err != nil {
		if c.Logf != nil {
			c.Logf("admin: %s %s refused: it could not be recorded: %v", action, target, err)
		}
		return notRecorded{err}
	}
	if done, ok := ctx.Value(recordedKey{}).(*[]string); ok {
		*done = append(*done, action+" "+target)
	} else if c.Logf != nil {
		c.Logf("admin: %s %s", action, target)
	}
	return nil
}

func (c *Console) action(r *http.Request, action, target, detail, data string) store.AdminAction {
	actor := PrincipalOf(r).Actor
	if actor == "" {
		actor = TokenActor
	}
	return store.AdminAction{Time: time.Now(), Actor: actor, Action: action, Target: target, Detail: detail, Data: data}
}

// note records an action that changes nothing, such as a check of the
// ledger or a refused sign-in: when the record fails, it is logged.
//
//lint:ignore U1000 the ledger check and single sign-on use it; they are in the Enterprise build
func (c *Console) note(ctx context.Context, a store.AdminAction) {
	if err := c.Config.RecordAdmin(ctx, a); err != nil && c.Logf != nil {
		c.Logf("admin: could not record %s %s: %v", a.Action, a.Target, err)
	}
}

// failed answers a refused change: status, or 500 when the change was undone
// because it could not be recorded.
func failed(w http.ResponseWriter, err error, status int) {
	var nr notRecorded
	if errors.As(err, &nr) {
		status = 500
	}
	apiError(w, status, err.Error())
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the body is not the expected JSON: %v", err)
	}
	return nil
}

func (c *Console) adminHierarchy(w http.ResponseWriter, r *http.Request) {
	ts, err := c.Config.ListTeams(r.Context())
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	ps, err := c.Config.ListProjects(r.Context())
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	ks, err := c.Config.ListKeys(r.Context())
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	if ts == nil {
		ts = []store.Team{}
	}
	if ps == nil {
		ps = []store.Project{}
	}
	if p := PrincipalOf(r); !p.ReadsAll() {
		var mt []store.Team
		for _, t := range ts {
			if t.ID == p.TeamID {
				mt = append(mt, t)
			}
		}
		var mp []store.Project
		for _, x := range ps {
			if x.TeamID == p.TeamID {
				mp = append(mp, x)
			}
		}
		ts, ps, ks = mt, mp, c.keysOfTeam(r, ks, p.TeamID)
	}
	if ts == nil {
		ts = []store.Team{}
	}
	if ps == nil {
		ps = []store.Project{}
	}
	if ks == nil {
		ks = []store.VirtualKey{}
	}
	writeJSON(w, map[string]any{"teams": ts, "projects": ps, "keys": ks})
}

func (c *Console) teamID(r *http.Request, name string) (string, error) {
	ts, err := c.Config.ListTeams(r.Context())
	if err != nil {
		return "", err
	}
	for _, t := range ts {
		if t.Name == name {
			return t.ID, nil
		}
	}
	return "", fmt.Errorf("no team named %q", name)
}

func (c *Console) projectID(r *http.Request, name string) (string, error) {
	ps, err := c.Config.ListProjects(r.Context())
	if err != nil {
		return "", err
	}
	for _, p := range ps {
		if p.Name == name {
			return p.ID, nil
		}
	}
	return "", fmt.Errorf("no project named %q", name)
}

func (c *Console) adminCreateTeam(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin); !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if err := validName("team", in.Name); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	t := store.Team{ID: identity.NewID("team_"), Name: in.Name, OrgID: c.OrgID, CreatedAt: time.Now()}
	err := c.atomically(r, func(ctx context.Context) error {
		if err := c.Config.CreateTeam(ctx, t); err != nil {
			return err
		}
		return c.record(ctx, r, "team.create", in.Name, "")
	})
	if err != nil {
		failed(w, err, 409)
		return
	}
	w.WriteHeader(201)
	writeJSON(w, t)
}

func (c *Console) adminDeleteTeam(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin); !ok {
		return
	}
	name := r.PathValue("name")
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.DeleteTeam(ctx, name); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "team.delete", name, "")
	})
	switch {
	case err != nil:
		failed(w, err, 409)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no team named %q", name))
	default:
		w.WriteHeader(204)
	}
}

func (c *Console) adminCreateProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Team string `json:"team"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if err := validName("project", in.Name); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	who, ok := require(w, r, RoleAdmin, RoleTeamLead)
	if !ok {
		return
	}
	if who.Role == RoleTeamLead {
		if in.Team != "" && in.Team != who.TeamName {
			apiError(w, 403, "a team lead creates projects in their own team only")
			return
		}
		in.Team = who.TeamName
	}
	p := store.Project{ID: identity.NewID("proj_"), Name: in.Name, OrgID: c.OrgID, CreatedAt: time.Now()}
	if in.Team != "" {
		id, err := c.teamID(r, in.Team)
		if err != nil {
			apiError(w, 404, err.Error())
			return
		}
		p.TeamID = id
	}
	err := c.atomically(r, func(ctx context.Context) error {
		if err := c.Config.CreateProject(ctx, p); err != nil {
			return err
		}
		return c.record(ctx, r, "project.create", in.Name, "team "+orNone(in.Team))
	})
	if err != nil {
		failed(w, err, 409)
		return
	}
	w.WriteHeader(201)
	writeJSON(w, p)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func (c *Console) adminDeleteProject(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !c.mayManageProject(w, r, name) {
		return
	}
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.DeleteProject(ctx, name); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "project.delete", name, "")
	})
	switch {
	case err != nil:
		failed(w, err, 409)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no project named %q", name))
	default:
		w.WriteHeader(204)
	}
}

// adminCreateKey creates a virtual key. The key is in the answer, once; only
// its hash is stored.
func (c *Console) adminCreateKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string `json:"name"`
		Project string `json:"project"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if err := validName("key", in.Name); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if PrincipalOf(r).Role == RoleTeamLead && in.Project == "" {
		apiError(w, 403, "a team lead creates keys in a project of their team")
		return
	}
	if in.Project != "" && !c.mayManageProject(w, r, in.Project) {
		return
	} else if in.Project == "" {
		if _, ok := require(w, r, RoleAdmin); !ok {
			return
		}
	}
	pid := ""
	if in.Project != "" {
		id, err := c.projectID(r, in.Project)
		if err != nil {
			apiError(w, 404, err.Error())
			return
		}
		pid = id
	}
	var secret string
	var k store.VirtualKey
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if secret, k, err = identity.CreateKey(ctx, c.Config, in.Name, c.OrgID); err != nil {
			return err
		}
		if pid != "" {
			if _, err := c.Config.SetKeyProject(ctx, k.ID, pid); err != nil {
				return err
			}
			k.ProjectID = pid
		}
		return c.record(ctx, r, "key.create", in.Name, "project "+orNone(in.Project))
	})
	if err != nil {
		failed(w, err, 409)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(201)
	writeJSON(w, map[string]any{"key": secret, "id": k.ID, "name": k.Name, "project_id": k.ProjectID,
		"note": "the key is shown once and stored as a hash; a lost key is replaced, never recovered"})
}

func (c *Console) adminRevokeKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !c.mayManageKey(w, r, name) {
		return
	}
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.RevokeKey(ctx, name); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "key.revoke", name, "")
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no active key named %q", name))
	default:
		w.WriteHeader(204)
	}
}

func (c *Console) adminMoveKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in struct {
		Project string `json:"project"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if !c.mayManageKey(w, r, name) {
		return
	}
	if PrincipalOf(r).Role == RoleTeamLead && (in.Project == "" || !c.mayManageProject(w, r, in.Project)) {
		if in.Project == "" {
			apiError(w, 403, "a team lead moves keys between their team's projects only")
		}
		return
	}
	pid := ""
	if in.Project != "" {
		id, err := c.projectID(r, in.Project)
		if err != nil {
			apiError(w, 404, err.Error())
			return
		}
		pid = id
	}
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.SetKeyProject(ctx, name, pid); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "key.move", name, "project "+orNone(in.Project))
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no key named %q", name))
	default:
		w.WriteHeader(204)
	}
}

// adminAddProvider stores a provider key, sealed under the master key. It is
// never returned, logged, or recorded (invariant 10).
func (c *Console) adminAddProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin); !ok {
		return
	}
	var in struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		BaseURL  string `json:"base_url"`
		Region   string `json:"region"`
		Key      string `json:"key"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	err := c.atomically(r, func(ctx context.Context) error {
		if err := AddCredential(ctx, c.Config, c.MasterKey, c.OrgID, in.Name, in.Provider, in.BaseURL, in.Region, in.Key); err != nil {
			return err
		}
		return c.record(ctx, r, "provider.add", in.Name, strings.TrimSpace(in.Provider+" "+strings.ToLower(strings.TrimSpace(in.Region))))
	})
	if err != nil {
		failed(w, err, 400)
		return
	}
	w.WriteHeader(201)
	writeJSON(w, map[string]any{"name": in.Name, "provider": in.Provider, "base_url": in.BaseURL})
}

// adminProviderRegion sets or clears the region of a stored provider
// connection (GV-4). Region pinning is a security setting, so the security
// role may change it too. An environment connection's region comes from
// KYGATE_REGION_<NAME>.
func (c *Console) adminProviderRegion(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin, RoleSecurity); !ok {
		return
	}
	var in struct {
		Region string `json:"region"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	region, err := NormalizeRegion(in.Region)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	name := r.PathValue("name")
	var ok bool
	err = c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.SetCredentialRegion(ctx, name, region); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "provider.region", name, region)
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no stored provider key named %q; a connection from an environment variable takes its region from %s", name, RegionVariable(name)))
	default:
		writeJSON(w, map[string]any{"name": name, "region": region})
	}
}

func (c *Console) adminDeleteProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin); !ok {
		return
	}
	name := r.PathValue("name")
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.DeleteCredential(ctx, name); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "provider.delete", name, "")
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, fmt.Sprintf("no stored provider key named %q (keys from environment variables are managed there)", name))
	default:
		w.WriteHeader(204)
	}
}

// policyDoc checks a policy id ("org", "team-NAME", "project-NAME",
// "key-NAME") and returns its level file, empty for the organization's.
func (c *Console) policyDoc(id string) (policy.LevelFile, error) {
	if id == policy.OrgDoc {
		return policy.LevelFile{}, nil
	}
	kind, name, ok := strings.Cut(id, "-")
	if !ok || (kind != "team" && kind != "project" && kind != "key") {
		return policy.LevelFile{}, errors.New("a policy id is org, team-NAME, project-NAME, or key-NAME")
	}
	if err := validName(kind, name); err != nil {
		return policy.LevelFile{}, err
	}
	return policy.LevelFile{Kind: kind, Name: name, Path: c.Policies.Docs().Where(id)}, nil
}

func (c *Console) adminPolicies(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID      string `json:"id"`
		Path    string `json:"path"`
		Version string `json:"version,omitempty"`
	}
	org := c.Policies.Current()
	rows := []row{{ID: "org", Path: c.Policies.Docs().Where(policy.OrgDoc), Version: org.Version}}
	for _, lf := range c.Policies.Levels() {
		if c.mayReadPolicy(r, lf.Kind+"-"+lf.Name) {
			rows = append(rows, row{ID: lf.Kind + "-" + lf.Name, Path: lf.Path})
		}
	}
	writeJSON(w, map[string]any{"rows": rows})
}

func (c *Console) adminGetPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !c.mayReadPolicy(r, id) {
		apiError(w, 403, "a team lead reads the organization's policy and their team's files only")
		return
	}
	if _, err := c.policyDoc(id); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	data, err := c.Policies.Docs().Get(id)
	if policy.IsNotExist(err) {
		apiError(w, 404, "no such policy")
		return
	}
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(data) // #nosec G705 -- YAML, never HTML: the console sends nosniff and its CSP (secure)
}

// adminPutPolicy validates a policy and writes it, keeping the previous
// version (a .bak file, or the database's history). A policy that would not
// load is refused, as is an organization policy with which a level's would
// no longer merge.
func (c *Console) adminPutPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	lf, err := c.policyDoc(id)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if !c.mayWritePolicy(w, r, id, data) {
		return
	}
	docs := c.Policies.Docs()
	base := docs.Base()
	var warnings []string
	if id == policy.OrgDoc {
		p, err := policy.Parse(data, base)
		if err != nil {
			apiError(w, 422, err.Error())
			return
		}
		warnings = p.Warnings
		for _, l := range c.Policies.Levels() {
			if _, err := policy.Effective(data, base, []policy.LevelFile{l}); err != nil {
				apiError(w, 422, fmt.Sprintf("%s would no longer merge with this policy: %v", l.Kind+"-"+l.Name, err))
				return
			}
		}
	} else {
		org, err := docs.Get(policy.OrgDoc)
		if err != nil {
			apiError(w, 500, err.Error())
			return
		}
		lf.Data = data
		p, err := policy.Effective(org, base, []policy.LevelFile{lf})
		if err != nil {
			apiError(w, 422, err.Error())
			return
		}
		warnings = p.Warnings
	}
	// The record first, the document last: a policy file is not in the
	// transaction, so it is written only once its record is.
	err = c.atomically(r, func(ctx context.Context) error {
		if err := c.record(ctx, r, "policy.write", id, fmt.Sprintf("%d bytes", len(data))); err != nil {
			return err
		}
		return docs.Put(ctx, id, data, PrincipalOf(r).Actor)
	})
	if err != nil {
		failed(w, err, 500)
		return
	}
	c.Policies.Reload()
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, map[string]any{"id": id, "path": docs.Where(id), "warnings": warnings})
}

func (c *Console) adminDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == policy.OrgDoc {
		apiError(w, 400, "the organization's policy cannot be deleted; write a new version instead")
		return
	}
	who := PrincipalOf(r)
	if who.Role != RoleAdmin && !(who.Role == RoleTeamLead && c.teamOwnsPolicy(r, who, id)) {
		apiError(w, 403, "your role ("+who.Role+") cannot delete this policy file")
		return
	}
	if _, err := c.policyDoc(id); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	if who.Role == RoleTeamLead {
		// Deleting the file would remove every section in it, including
		// those other roles set.
		old, err := c.Policies.Docs().Get(id)
		if err != nil && !policy.IsNotExist(err) {
			apiError(w, 500, err.Error())
			return
		}
		if held, err := changedSections(old, []byte("{}"), policySections[RoleTeamLead]); err != nil {
			apiError(w, 422, err.Error())
			return
		} else if len(held) > 0 {
			apiError(w, 403, fmt.Sprintf("this file holds %s, which your role (%s) may not change; ask an administrator, or write the file without your own sections",
				strings.Join(held, ", "), who.Role))
			return
		}
	}
	err := c.atomically(r, func(ctx context.Context) error {
		if err := c.record(ctx, r, "policy.delete", id, "the previous version is kept"); err != nil {
			return err
		}
		return c.Policies.Docs().Delete(ctx, id, PrincipalOf(r).Actor)
	})
	if policy.IsNotExist(err) {
		apiError(w, 404, "no such policy")
		return
	}
	if err != nil {
		failed(w, err, 500)
		return
	}
	c.Policies.Reload()
	w.WriteHeader(204)
}

func (c *Console) adminLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := require(w, r, RoleAdmin, RoleSecurity); !ok {
		return
	}
	rows, err := c.Config.ListAdmin(r.Context(), 200)
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	if rows == nil {
		rows = []store.AdminAction{}
	}
	writeJSON(w, map[string]any{"rows": rows})
}
