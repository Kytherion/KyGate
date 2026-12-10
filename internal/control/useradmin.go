package control

// The API of end-user identity (AC-3): a key's signing secret for
// application user tokens, whether a key requires a user token, and the
// pseudonym that stands for a person in reports.

import (
	"context"
	"net/http"
	"strings"

	"github.com/Kytherion/KyGate/internal/store"
)

func (c *Console) userRoutes(api *http.ServeMux) {
	api.HandleFunc("POST /api/v1/admin/keys/{name}/user-secret", c.adminUserSecret)
	api.HandleFunc("DELETE /api/v1/admin/keys/{name}/user-secret", c.adminDeleteUserSecret)
	api.HandleFunc("PUT /api/v1/admin/keys/{name}/require-user", c.adminRequireUser)
	api.HandleFunc("POST /api/v1/users/pseudonym", c.userPseudonym)
}

// adminUserSecret creates or replaces a key's signing secret and returns it,
// once. The earlier secret stops working at once.
func (c *Console) adminUserSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !c.mayManageKey(w, r, name) {
		return
	}
	var secret string
	var k store.VirtualKey
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if secret, k, err = CreateUserSecret(ctx, c.Config, c.MasterKey, c.OrgID, name); err != nil {
			return err
		}
		return c.record(ctx, r, "key.user_secret", k.Name, "created; shown once")
	})
	if err != nil {
		failed(w, err, 404)
		return
	}
	w.WriteHeader(201)
	writeJSON(w, map[string]any{"key": k.Name, "secret": secret})
}

func (c *Console) adminDeleteUserSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !c.mayManageKey(w, r, name) {
		return
	}
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.SetKeyUserSecret(ctx, name, nil); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "key.user_secret", name, "removed")
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, "no active key named "+name)
	default:
		w.WriteHeader(204)
	}
}

// adminRequireUser sets whether a key refuses requests that name no person.
func (c *Console) adminRequireUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !c.mayManageKey(w, r, name) {
		return
	}
	var in struct {
		Required bool `json:"required"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	state := "off"
	if in.Required {
		state = "on"
	}
	var ok bool
	err := c.atomically(r, func(ctx context.Context) (err error) {
		if ok, err = c.Config.SetKeyRequireUser(ctx, name, in.Required); err != nil || !ok {
			return err
		}
		return c.record(ctx, r, "key.require_user", name, state)
	})
	switch {
	case err != nil:
		failed(w, err, 500)
	case !ok:
		apiError(w, 404, "no active key named "+name)
	default:
		writeJSON(w, map[string]any{"key": name, "require_user": in.Required})
	}
}

// userPseudonym turns a person's ID into the pseudonym reports show, so that
// anyone who knows an ID can find that person's figures. The ID is neither
// stored nor recorded.
func (c *Console) userPseudonym(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &in); err != nil || strings.TrimSpace(in.ID) == "" {
		apiError(w, 400, "send {\"id\": \"the person's ID or email\"}")
		return
	}
	writeJSON(w, map[string]any{"user": Pseudonym(c.MasterKey, c.OrgID, in.ID)})
}
