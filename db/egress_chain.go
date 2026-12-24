package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/jackc/pgx/v5/pgconn"
)

// Egress chains: ordered SOCKS5/HTTP/Tor hops shared by the panel, runner,
// egress proxy and chain gateway. The hops JSON carries credentials and is
// sealed at rest like every other secret column; the record handed to callers
// holds the opened (plain) hops and must never be serialized to an API
// response without masking.

const (
	EgressChainDefaultSetting  = "egress_chain_default_id"
	DefaultEgressCheckURL      = "https://api.ipify.org"
	DefaultEgressCheckInterval = 300
	MaxEgressChainNameRunes    = 100
)

var (
	ErrEgressChainInvalid   = errors.New("invalid egress chain")
	ErrEgressChainDuplicate = errors.New("an egress chain with this name already exists")
	ErrEgressChainNotFound  = errors.New("egress chain not found")
)

// colEgressChainHops marks the hops JSONB column as encrypting-at-rest. The
// same secret column list is used by the rotation/backfill machinery, so a
// chain's credentials are re-encrypted with every key rotation.
var colEgressChainHops = secretColumn{"egress_chains", "hops", true, ""}

// EgressChainRecord is one row of egress_chains with the hops decrypted.
type EgressChainRecord struct {
	ID                   int64
	Name                 string
	Hops                 []sandbox.EgressChainHop
	ResolveMode          string
	CheckURLs            []string
	ExpectedExitIPs      []string
	CheckIntervalSeconds int
	RequireHealthy       bool
	KillSwitch           bool
	Enabled              bool
	LastCheckAt          *time.Time
	LastCheckOK          *bool
	LastExitIP           *string
	LastError            *string
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// EgressChainInput is the writable form of a chain profile.
type EgressChainInput struct {
	Name                 string
	Hops                 []sandbox.EgressChainHop
	ResolveMode          string
	CheckURLs            []string
	ExpectedExitIPs      []string
	CheckIntervalSeconds int
	RequireHealthy       bool
	KillSwitch           bool
	Enabled              bool
}

// RuntimeChain is the sandbox-facing chain used by the proxy/gateway/check.
func (r EgressChainRecord) RuntimeChain() sandbox.EgressChain {
	return sandbox.EgressChain{
		Hops:           append([]sandbox.EgressChainHop(nil), r.Hops...),
		ResolveMode:    r.ResolveMode,
		RequireHealthy: r.RequireHealthy,
		KillSwitch:     r.KillSwitch,
	}
}

const egressChainCols = `id, name, hops, resolve_mode, check_urls, expected_exit_ips, check_interval_seconds, require_healthy, kill_switch, enabled, last_check_at, last_check_ok, last_exit_ip, last_error, created_at, updated_at`

func scanEgressChain(row interface{ Scan(...any) error }) (EgressChainRecord, error) {
	var r EgressChainRecord
	var hopsRaw, checkURLsRaw, expectedRaw []byte
	var lastCheckAt sql.NullTime
	var lastCheckOK sql.NullBool
	var lastExitIP, lastError sql.NullString
	err := row.Scan(
		&r.ID, &r.Name, &hopsRaw, &r.ResolveMode, &checkURLsRaw, &expectedRaw,
		&r.CheckIntervalSeconds, &r.RequireHealthy, &r.KillSwitch, &r.Enabled,
		&lastCheckAt, &lastCheckOK, &lastExitIP, &lastError, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return r, err
	}
	if lastCheckAt.Valid {
		r.LastCheckAt = &lastCheckAt.Time
	}
	if lastCheckOK.Valid {
		r.LastCheckOK = &lastCheckOK.Bool
	}
	if lastExitIP.Valid {
		r.LastExitIP = &lastExitIP.String
	}
	if lastError.Valid {
		r.LastError = &lastError.String
	}
	opened, err := openSecret(colEgressChainHops, string(hopsRaw))
	if err != nil {
		return r, fmt.Errorf("egress chain %d: open hops: %w", r.ID, err)
	}
	if err := json.Unmarshal([]byte(opened), &r.Hops); err != nil {
		return r, fmt.Errorf("egress chain %d: invalid stored hops", r.ID)
	}
	if err := json.Unmarshal(checkURLsRaw, &r.CheckURLs); err != nil {
		return r, fmt.Errorf("egress chain %d: invalid stored check_urls", r.ID)
	}
	if err := json.Unmarshal(expectedRaw, &r.ExpectedExitIPs); err != nil {
		return r, fmt.Errorf("egress chain %d: invalid stored expected_exit_ips", r.ID)
	}
	return r, nil
}

// normalizeEgressChainInput validates and fills defaults. Errors never echo
// credentials.
func normalizeEgressChainInput(in EgressChainInput) (EgressChainInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > MaxEgressChainNameRunes {
		return in, fmt.Errorf("%w: name must be 1-%d characters", ErrEgressChainInvalid, MaxEgressChainNameRunes)
	}
	chain := sandbox.EgressChain{
		Hops:        in.Hops,
		ResolveMode: in.ResolveMode,
	}
	if err := sandbox.NormalizeEgressChain(&chain); err != nil {
		return in, fmt.Errorf("%w: %v", ErrEgressChainInvalid, err)
	}
	in.Hops = chain.Hops
	in.ResolveMode = chain.ResolveMode
	if len(in.CheckURLs) == 0 {
		in.CheckURLs = []string{DefaultEgressCheckURL}
	}
	if err := sandbox.ValidateEgressCheckURLs(in.CheckURLs); err != nil {
		return in, fmt.Errorf("%w: %v", ErrEgressChainInvalid, err)
	}
	if err := sandbox.ValidateEgressExpectedIPs(in.ExpectedExitIPs); err != nil {
		return in, fmt.Errorf("%w: %v", ErrEgressChainInvalid, err)
	}
	if in.CheckIntervalSeconds == 0 {
		in.CheckIntervalSeconds = DefaultEgressCheckInterval
	}
	if in.CheckIntervalSeconds < 30 {
		return in, fmt.Errorf("%w: check_interval_seconds must be at least 30", ErrEgressChainInvalid)
	}
	return in, nil
}

func egressChainWriteErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "egress_chains_name_key" {
		return ErrEgressChainDuplicate
	}
	return err
}

// ListEgressChains returns every chain profile, oldest first.
func (d *DB) ListEgressChains() ([]EgressChainRecord, error) {
	rows, err := d.Query(`SELECT ` + egressChainCols + ` FROM egress_chains ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EgressChainRecord{}
	for rows.Next() {
		r, err := scanEgressChain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetEgressChain returns one profile, ErrEgressChainNotFound when absent.
func (d *DB) GetEgressChain(id int64) (EgressChainRecord, error) {
	r, err := scanEgressChain(d.QueryRow(`SELECT `+egressChainCols+` FROM egress_chains WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return EgressChainRecord{}, ErrEgressChainNotFound
	}
	return r, err
}

// CreateEgressChain inserts a profile. Credentials are sealed before they
// reach the database.
func (d *DB) CreateEgressChain(ctx context.Context, in EgressChainInput) (EgressChainRecord, error) {
	in, err := normalizeEgressChainInput(in)
	if err != nil {
		return EgressChainRecord{}, err
	}
	hopsRaw, err := json.Marshal(in.Hops)
	if err != nil {
		return EgressChainRecord{}, err
	}
	sealed, err := sealSecret(colEgressChainHops, string(hopsRaw))
	if err != nil {
		return EgressChainRecord{}, err
	}
	checkRaw, err := json.Marshal(in.CheckURLs)
	if err != nil {
		return EgressChainRecord{}, err
	}
	expectedRaw, err := json.Marshal(in.ExpectedExitIPs)
	if err != nil {
		return EgressChainRecord{}, err
	}
	r, err := scanEgressChain(d.QueryRowContext(ctx, `
INSERT INTO egress_chains(name, hops, resolve_mode, check_urls, expected_exit_ips, check_interval_seconds, require_healthy, kill_switch, enabled)
VALUES ($1, $2::jsonb, $3, $4::jsonb, $5::jsonb, $6, $7, $8, $9)
RETURNING `+egressChainCols,
		in.Name, sealed, in.ResolveMode, string(checkRaw), string(expectedRaw), in.CheckIntervalSeconds, in.RequireHealthy, in.KillSwitch, in.Enabled))
	if err != nil {
		return EgressChainRecord{}, egressChainWriteErr(err)
	}
	return r, nil
}

// UpdateEgressChain replaces the writable fields of a profile. A missing row
// returns ErrEgressChainNotFound.
func (d *DB) UpdateEgressChain(ctx context.Context, id int64, in EgressChainInput) (EgressChainRecord, error) {
	in, err := normalizeEgressChainInput(in)
	if err != nil {
		return EgressChainRecord{}, err
	}
	hopsRaw, err := json.Marshal(in.Hops)
	if err != nil {
		return EgressChainRecord{}, err
	}
	sealed, err := sealSecret(colEgressChainHops, string(hopsRaw))
	if err != nil {
		return EgressChainRecord{}, err
	}
	checkRaw, err := json.Marshal(in.CheckURLs)
	if err != nil {
		return EgressChainRecord{}, err
	}
	expectedRaw, err := json.Marshal(in.ExpectedExitIPs)
	if err != nil {
		return EgressChainRecord{}, err
	}
	r, err := scanEgressChain(d.QueryRowContext(ctx, `
UPDATE egress_chains
SET name=$2, hops=$3::jsonb, resolve_mode=$4, check_urls=$5::jsonb, expected_exit_ips=$6::jsonb,
    check_interval_seconds=$7, require_healthy=$8, kill_switch=$9, enabled=$10, updated_at=now()
WHERE id=$1
RETURNING `+egressChainCols,
		id, in.Name, sealed, in.ResolveMode, string(checkRaw), string(expectedRaw), in.CheckIntervalSeconds, in.RequireHealthy, in.KillSwitch, in.Enabled))
	if errors.Is(err, sql.ErrNoRows) {
		return EgressChainRecord{}, ErrEgressChainNotFound
	}
	if err != nil {
		return EgressChainRecord{}, egressChainWriteErr(err)
	}
	return r, nil
}

// DeleteEgressChain removes a profile and, when it was the global default,
// clears the default setting in the same transaction. tasks.egress_chain_id
// is set to NULL by the foreign key.
func (d *DB) DeleteEgressChain(ctx context.Context, id int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	res, err := tx.ExecContext(ctx, `DELETE FROM egress_chains WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEgressChainNotFound
	}
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, EgressChainDefaultSetting).Scan(&current); err == nil && current == strconv.FormatInt(id, 10) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key=$1`, EgressChainDefaultSetting); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ActivateEgressChain sets the global default chain id.
func (d *DB) ActivateEgressChain(ctx context.Context, id int64) error {
	var exists bool
	if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM egress_chains WHERE id=$1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrEgressChainNotFound
	}
	_, err := d.ExecContext(ctx, insertSettings+"($1, $2)"+updateSettings, EgressChainDefaultSetting, strconv.FormatInt(id, 10))
	return err
}

// ActiveEgressChainID returns the global default chain id, ok=false when none
// is configured or the setting is not a number.
func (d *DB) ActiveEgressChainID() (int64, bool, error) {
	raw, ok, err := d.GetSetting(EgressChainDefaultSetting)
	if err != nil || !ok {
		return 0, false, err
	}
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, false, nil
	}
	return id, true, nil
}

// ResolveTaskEgressChain resolves a task's effective chain profile: the
// task-level override when set, else the global default. explicit reports
// whether the task named the profile itself. found=false means no chain
// applies (direct behaviour). A missing profile referenced by a task or by
// the default setting is an error, never a silent fallback to direct.
func (d *DB) ResolveTaskEgressChain(taskID int64) (rec *EgressChainRecord, explicit bool, err error) {
	var override sql.NullInt64
	if err := d.QueryRow(`SELECT egress_chain_id FROM tasks WHERE id=$1`, taskID).Scan(&override); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
		// No task row (for example a refresh for a task being created):
		// there is no override; the global default still applies.
		override = sql.NullInt64{}
	}
	var id int64
	if override.Valid {
		explicit = true
		id = override.Int64
	} else {
		def, ok, err := d.ActiveEgressChainID()
		if err != nil || !ok {
			return nil, false, err
		}
		id = def
	}
	r, err := d.GetEgressChain(id)
	if errors.Is(err, ErrEgressChainNotFound) {
		return nil, false, fmt.Errorf("egress chain %d referenced by task %d is missing", id, taskID)
	}
	if err != nil {
		return nil, false, err
	}
	return &r, explicit, nil
}

// TasksUsingEgressChain lists the tasks whose effective chain is chainID:
// explicit overrides plus (when chainID is the global default) tasks that
// inherit it. Used to tear down task egress when the chain turns unhealthy.
func (d *DB) TasksUsingEgressChain(ctx context.Context, chainID int64) ([]int64, error) {
	defID, hasDefault, err := d.ActiveEgressChainID()
	if err != nil {
		return nil, err
	}
	query := `SELECT id FROM tasks WHERE egress_chain_id=$1 ORDER BY id`
	if hasDefault && defID == chainID {
		query = `SELECT id FROM tasks WHERE egress_chain_id=$1 OR egress_chain_id IS NULL ORDER BY id`
	}
	rows, err := d.QueryContext(ctx, query, chainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SetTaskEgressChain sets or clears the per-task override. nil inherits the
// global default.
func (d *DB) SetTaskEgressChain(taskID int64, chainID *int64) error {
	res, err := d.Exec(`UPDATE tasks SET egress_chain_id=$2 WHERE id=$1`, taskID, chainID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// TaskEgressChainID returns the task's explicit override (nil when it inherits
// the global default).
func (d *DB) TaskEgressChainID(taskID int64) (*int64, error) {
	var id sql.NullInt64
	if err := d.QueryRow(`SELECT egress_chain_id FROM tasks WHERE id=$1`, taskID).Scan(&id); err != nil {
		return nil, err
	}
	if !id.Valid {
		return nil, nil
	}
	v := id.Int64
	return &v, nil
}

// RecordEgressChainCheck stores one check result and returns the updated row.
func (d *DB) RecordEgressChainCheck(ctx context.Context, id int64, ok bool, exitIP, errText string) (EgressChainRecord, error) {
	var ip, errVal sql.NullString
	if exitIP != "" {
		ip = sql.NullString{String: exitIP, Valid: true}
	}
	if errText != "" {
		errVal = sql.NullString{String: errText, Valid: true}
	}
	r, err := scanEgressChain(d.QueryRowContext(ctx, `
UPDATE egress_chains
SET last_check_at=now(), last_check_ok=$2, last_exit_ip=$3, last_error=$4
WHERE id=$1
RETURNING `+egressChainCols, id, ok, ip, errVal))
	if errors.Is(err, sql.ErrNoRows) {
		return EgressChainRecord{}, ErrEgressChainNotFound
	}
	return r, err
}
