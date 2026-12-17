package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/iBlog/iblog-ms-go-identity/internal/domain/access"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/errs"
)

// Access stores roles, permissions, policies and the audit log.
type Access struct{ Pool *pgxpool.Pool }

var _ access.Repository = (*Access)(nil)

func (r *Access) Roles(ctx context.Context, names []string) ([]access.Role, error) {
	rows, err := r.Pool.Query(ctx, `SELECT r.name, r.title, r.description, r.is_system, r.wildcard,
			coalesce(array_agg(rp.code ORDER BY rp.code) FILTER (WHERE rp.code IS NOT NULL), '{}')
		FROM roles r LEFT JOIN role_permissions rp ON rp.role = r.name
		WHERE $1::text[] IS NULL OR r.name = ANY($1)
		GROUP BY r.name ORDER BY r.is_system DESC, r.name`, names)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (access.Role, error) {
		var x access.Role
		return x, row.Scan(&x.Name, &x.Title, &x.Description, &x.System, &x.Wildcard, &x.Permissions)
	})
}

func (r *Access) CreateRole(ctx context.Context, x access.Role) error {
	_, err := r.Pool.Exec(ctx, `INSERT INTO roles (name, title, description, wildcard) VALUES ($1,$2,$3,$4)`,
		x.Name, x.Title, x.Description, x.Wildcard)
	if isUnique(err) {
		return errs.Conflict("access.role_exists", "role %s exists", x.Name)
	}
	return err
}

func (r *Access) DeleteRole(ctx context.Context, name string) (bool, error) {
	t, err := r.Pool.Exec(ctx, `DELETE FROM roles WHERE name=$1 AND NOT is_system`, name)
	return t.RowsAffected() == 1, err
}

func (r *Access) Grant(ctx context.Context, role, code string) error {
	t, err := r.Pool.Exec(ctx, `INSERT INTO role_permissions (role, code)
		SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM roles WHERE name=$1) AND EXISTS (SELECT 1 FROM permissions WHERE code=$2)
		ON CONFLICT DO NOTHING`, role, code)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		var ok bool
		if err := r.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM role_permissions WHERE role=$1 AND code=$2)`, role, code).Scan(&ok); err != nil || ok {
			return err
		}
		return errs.NotFound("access.not_found", "no such role or permission")
	}
	return nil
}

func (r *Access) Revoke(ctx context.Context, role, code string) error {
	_, err := r.Pool.Exec(ctx, `DELETE FROM role_permissions WHERE role=$1 AND code=$2`, role, code)
	return err
}

func (r *Access) Permissions(ctx context.Context) ([]access.Permission, error) {
	rows, err := r.Pool.Query(ctx, `SELECT code, description FROM permissions ORDER BY code`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[access.Permission])
}

func (r *Access) Policies(ctx context.Context, role string) ([]access.Policy, error) {
	rows, err := r.Pool.Query(ctx, `SELECT id::text, name, resource, action, effect, priority, enabled, roles, root
		FROM policies WHERE $1 = '' OR roles = '{}' OR $1 = ANY(roles)
		ORDER BY priority, name`, role)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (access.Policy, error) {
		var p access.Policy
		var root []byte
		if err := row.Scan(&p.ID, &p.Name, &p.Resource, &p.Action, &p.Effect, &p.Priority, &p.Enabled, &p.Roles, &root); err != nil {
			return p, err
		}
		if len(root) > 0 && string(root) != "null" {
			p.Root = &access.Group{}
			if err := json.Unmarshal(root, p.Root); err != nil {
				return p, err
			}
		}
		return p, nil
	})
}

func (r *Access) SavePolicy(ctx context.Context, p *access.Policy) error {
	var root []byte
	if p.Root != nil {
		var err error
		if root, err = json.Marshal(p.Root); err != nil {
			return err
		}
	}
	if p.Roles == nil {
		p.Roles = []string{}
	}
	if p.ID == "" {
		p.ID = uuid.Must(uuid.NewV7()).String()
		_, err := r.Pool.Exec(ctx, `INSERT INTO policies (id, name, resource, action, effect, priority, enabled, roles, root)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, p.ID, p.Name, p.Resource, p.Action, p.Effect, p.Priority, p.Enabled, p.Roles, root)
		return err
	}
	if _, err := uuid.Parse(p.ID); err != nil {
		return errs.NotFound("access.policy_not_found", "policy not found")
	}
	t, err := r.Pool.Exec(ctx, `UPDATE policies SET name=$2, resource=$3, action=$4, effect=$5, priority=$6, enabled=$7, roles=$8, root=$9
		WHERE id=$1`, p.ID, p.Name, p.Resource, p.Action, p.Effect, p.Priority, p.Enabled, p.Roles, root)
	if err == nil && t.RowsAffected() == 0 {
		return errs.NotFound("access.policy_not_found", "policy not found")
	}
	return err
}

func (r *Access) DeletePolicy(ctx context.Context, id string) (bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return false, nil
	}
	t, err := r.Pool.Exec(ctx, `DELETE FROM policies WHERE id=$1`, id)
	return t.RowsAffected() == 1, err
}

func (r *Access) Record(ctx context.Context, e access.Event) error {
	meta, err := json.Marshal(e.Metadata)
	if err != nil || e.Metadata == nil {
		meta = []byte("{}")
	}
	if e.ID == "" {
		e.ID = uuid.Must(uuid.NewV7()).String()
	}
	_, err = r.Pool.Exec(ctx, `INSERT INTO audit_events (id, occurred_at, actor_id, action, target, success, ip, user_agent, metadata)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, e.ID, e.At, e.ActorID, e.Action, e.Target, e.Success, e.IP, e.Agent, meta)
	return err
}

func (r *Access) Audit(ctx context.Context, actorID int64, limit int) ([]access.Event, error) {
	rows, err := r.Pool.Query(ctx, `SELECT id::text, occurred_at, actor_id, action, target, success, ip, user_agent, metadata
		FROM audit_events WHERE $1 = 0 OR actor_id = $1 ORDER BY occurred_at DESC, id DESC LIMIT $2`, actorID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (access.Event, error) {
		var e access.Event
		var meta []byte
		if err := row.Scan(&e.ID, &e.At, &e.ActorID, &e.Action, &e.Target, &e.Success, &e.IP, &e.Agent, &meta); err != nil {
			return e, err
		}
		_ = json.Unmarshal(meta, &e.Metadata)
		return e, nil
	})
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}
