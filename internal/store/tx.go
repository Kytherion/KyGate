package store

import (
	"context"
	"database/sql"
)

// Transactions that span several store calls. Atomic puts a transaction in
// the context it gives its function; the SQL drivers run each statement on
// Conn(ctx, db), and a method that needs a transaction of its own starts it
// with Begin, so that every call made with that context joins the one
// transaction. This is how an administrator's change and its record in the
// audit trail are kept together, or not at all (GV-3).

// Querier runs statements: a database, or a transaction.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
}

type txKey struct{ db *sql.DB }

// Conn is what a statement on db runs on: the transaction ctx carries for db,
// else db itself.
func Conn(ctx context.Context, db *sql.DB) Querier {
	if tx, ok := ctx.Value(txKey{db}).(*sql.Tx); ok {
		return tx
	}
	return db
}

// savepoint names the savepoints of nested transactions. SQLite and
// PostgreSQL both refer to the most recent savepoint of a name, so one name
// serves every level.
const savepoint = "kygate_inner"

// Tx is the transaction of a store method that needs one. Inside a
// transaction ctx already carries for the same database, it is a savepoint of
// that one: Commit keeps the method's statements and Rollback undoes them
// alone, and the outer transaction decides the rest. After a failed statement,
// PostgreSQL accepts no other in a transaction until it rolls back to a
// savepoint, so the outer transaction stays usable.
type Tx struct {
	*sql.Tx
	ctx    context.Context
	nested bool
	done   bool
}

// Begin starts a method's transaction on db, or a savepoint of the one ctx
// carries for db.
func Begin(ctx context.Context, db *sql.DB) (*Tx, error) {
	if tx, ok := ctx.Value(txKey{db}).(*sql.Tx); ok {
		if _, err := tx.ExecContext(ctx, "SAVEPOINT "+savepoint); err != nil {
			return nil, err
		}
		return &Tx{Tx: tx, ctx: ctx, nested: true}, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, ctx: ctx}, nil
}

// Commit keeps the statements: it commits the transaction, or releases its
// savepoint.
func (t *Tx) Commit() error {
	if t.done {
		return sql.ErrTxDone
	}
	t.done = true
	if t.nested {
		_, err := t.Tx.ExecContext(t.ctx, "RELEASE SAVEPOINT "+savepoint)
		return err
	}
	return t.Tx.Commit()
}

// Rollback undoes the statements. After Commit it does nothing but return
// sql.ErrTxDone, so that it can be deferred.
func (t *Tx) Rollback() error {
	if t.done {
		return sql.ErrTxDone
	}
	t.done = true
	if t.nested {
		if _, err := t.Tx.ExecContext(t.ctx, "ROLLBACK TO SAVEPOINT "+savepoint); err != nil {
			return err
		}
		_, err := t.Tx.ExecContext(t.ctx, "RELEASE SAVEPOINT "+savepoint)
		return err
	}
	return t.Tx.Rollback()
}

// Atomic runs fn in one transaction on db: the store calls on db that fn
// makes with the context it receives all take effect, or none does, when fn
// returns an error or the commit fails. Inside another transaction on db, fn's
// statements form a savepoint of it. Code inside fn must use that context for
// every call on db: a call made with another one would wait for the
// transaction's lock (SQLite) or not see its changes.
func Atomic(ctx context.Context, db *sql.DB, fn func(ctx context.Context) error) error {
	tx, err := Begin(ctx, db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(context.WithValue(ctx, txKey{db}, tx.Tx)); err != nil {
		return err
	}
	return tx.Commit()
}
