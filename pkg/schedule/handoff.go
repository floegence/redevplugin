package schedule

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// LedgerReceiver writes into a successor schema using the caller's transaction.
// Each function must succeed before the source grants ownership. A receiver
// must not commit, dispatch work or produce any out-of-transaction effects.
type LedgerReceiver struct {
	Begin func() error
	Plan  func(Plan) error
	Claim func(Claim) error
}

// InspectLedger validates an exact released standalone schedule database in a
// read-only transaction. The plugin Host control database has a separate owner.
func InspectLedger(tx *sql.Tx) error {
	if tx == nil {
		return ErrInvalid
	}
	var version int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version != 1 && version != 2 {
		return fmt.Errorf("%w: unsupported schedule ledger version %d", ErrInvalid, version)
	}
	if err := verifyStore(tx); err != nil {
		return err
	}
	return visitLedgerClaims(context.Background(), tx, func(Claim) error { return nil })
}

// HandoffLedger transfers all plans and receipts, including terminal history
// and interrupted submissions, to a successor in one SQLite transaction.
// The caller holds the exclusive schedule file lease, rolls back every error,
// and verifies and marks the successor schema before committing. Interruption
// during a dispatch yields the same uncertainty as a normal scheduler restart.
func HandoffLedger(ctx context.Context, tx *sql.Tx, receiver LedgerReceiver) error {
	if ctx == nil || receiver.Begin == nil || receiver.Plan == nil || receiver.Claim == nil {
		return ErrInvalid
	}
	if err := InspectLedger(tx); err != nil {
		return err
	}
	if err := receiver.Begin(); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT body FROM schedule_plans ORDER BY id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var body string
		var p Plan
		if err = rows.Scan(&body); err == nil {
			err = json.Unmarshal([]byte(body), &p)
		}
		if err == nil {
			err = receiver.Plan(p)
		}
		if err != nil {
			break
		}
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return err
	}
	if err = visitLedgerClaims(ctx, tx, receiver.Claim); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DROP TABLE schedule_claims; DROP TABLE schedule_plans; PRAGMA application_id=0;`)
	return err
}

func visitLedgerClaims(ctx context.Context, tx *sql.Tx, receive func(Claim) error) error {
	// Verify the immutable owner and revision against the retained plan, including
	// snapshots created before the plan's latest revision. Never filter bad rows.
	var inconsistent int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM schedule_claims c LEFT JOIN schedule_plans p ON p.id=c.plan_id WHERE p.id IS NULL OR c.owner<>p.owner OR c.revision<1 OR c.revision>p.revision)`).Scan(&inconsistent); err != nil {
		return err
	}
	if inconsistent != 0 {
		return fmt.Errorf("%w: inconsistent claim owner or revision", ErrInvalid)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+claimColumns+` FROM schedule_claims ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanClaim(rows)
		if err != nil {
			return err
		}
		if !json.Valid(c.Payload) || len(c.Payload) > 65536 || c.ID != claimID(Plan{ID: c.PlanID, Revision: c.PlanRevision}, c.ScheduledAt) || c.Reference != "" && !bounded(c.Reference, 512) || !validReceipt(c) {
			return fmt.Errorf("%w: inconsistent claim", ErrInvalid)
		}
		if c.State == "dispatching" {
			c.State, c.Outcome = "unknown", "dispatch_interrupted"
		}
		if err = receive(c); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Only dispositions written by released versions can transfer authority.
func validReceipt(c Claim) bool {
	switch c.State {
	case "queued", "dispatching":
		return c.Reference == "" && c.Outcome == ""
	case "accepted":
		return c.Reference != "" && c.Outcome == ""
	case "completed":
		return c.Outcome == "completed" || c.Outcome == "failed" || c.Outcome == "canceled" || c.Outcome == "not_committed"
	case "discarded":
		return c.Reference == "" && (c.Outcome == "coalesced" || c.Outcome == "plan_updated")
	case "unknown":
		return c.Outcome == "unknown" || c.Outcome == "dispatch_interrupted"
	}
	return false
}
