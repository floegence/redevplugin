package controlstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

var ErrEnvironmentStorageConflict = errors.New("environment storage already belongs to a different identity")

type StorageInventory struct {
	EnvironmentID string
	OwnerEnvHash  string
	SchemaVersion int
	Partitions    []string
}

func InspectEnvironmentStorage(ctx context.Context, path string) (StorageInventory, error) {
	db, err := openSQLiteReadOnly(path)
	if err != nil {
		return StorageInventory{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return StorageInventory{}, err
	}
	defer tx.Rollback()
	if err := validateSchema(ctx, tx); err != nil {
		return StorageInventory{}, err
	}
	return environmentStorageInventory(ctx, tx)
}

func environmentStorageInventory(ctx context.Context, db schemaReader) (StorageInventory, error) {
	var inventory StorageInventory
	if err := db.QueryRowContext(ctx, `SELECT version FROM control_schema WHERE id=1`).Scan(&inventory.SchemaVersion); err != nil {
		return inventory, err
	}
	if inventory.SchemaVersion >= 9 {
		err := db.QueryRowContext(ctx, `SELECT environment_id,owner_env_hash FROM environment_storage_binding WHERE id=1`).Scan(&inventory.EnvironmentID, &inventory.OwnerEnvHash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return inventory, err
		}
	}
	tables := []string{"plugin_records", "plugin_data_objects", "plugin_data_bindings", "permission_grants", "security_policies", "execution", "confirmation_intents", "confirmation_session_revocations", "session_fences", "session_teardown_phases"}
	for index, table := range []string{"selected_file_resources", "network_connections", "plugin_data_history", "background_intervals"} {
		if inventory.SchemaVersion >= index+2 {
			tables = append(tables, table)
		}
	}
	queries := make([]string, 0, len(tables))
	for _, table := range tables {
		queries = append(queries, "SELECT DISTINCT owner_env_hash FROM "+table)
	}
	rows, err := db.QueryContext(ctx, strings.Join(queries, " UNION ")+" ORDER BY owner_env_hash")
	if err != nil {
		return inventory, err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return inventory, err
		}
		inventory.Partitions = append(inventory.Partitions, hash)
	}
	return inventory, rows.Err()
}

func migrateEnvironmentStorage(ctx context.Context, query dataHistoryMigrator) error {
	if _, err := query.ExecContext(ctx, `CREATE TABLE environment_storage_binding (id INTEGER PRIMARY KEY CHECK(id=1), environment_id TEXT NOT NULL, owner_env_hash TEXT NOT NULL)`); err != nil {
		return err
	}
	_, err := query.ExecContext(ctx, `UPDATE control_schema SET version=9 WHERE id=1 AND version=8`)
	return err
}

func (s *Store) BindEnvironmentStorage(ctx context.Context, environmentID, ownerHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	inventory, err := environmentStorageInventory(ctx, tx)
	if err != nil {
		return err
	}
	if len(inventory.Partitions) > 1 || len(inventory.Partitions) == 1 && inventory.Partitions[0] != ownerHash {
		return ErrEnvironmentStorageConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO environment_storage_binding(id,environment_id,owner_env_hash) VALUES(1,?,?) ON CONFLICT(id) DO NOTHING`, environmentID, ownerHash); err != nil {
		return err
	}
	var storedID, storedHash string
	if err := tx.QueryRowContext(ctx, `SELECT environment_id,owner_env_hash FROM environment_storage_binding WHERE id=1`).Scan(&storedID, &storedHash); err != nil {
		return err
	}
	if storedID != environmentID || storedHash != ownerHash {
		return ErrEnvironmentStorageConflict
	}
	return tx.Commit()
}

func (s *Store) EnvironmentStorageBound(ctx context.Context) (bool, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT environment_id FROM environment_storage_binding WHERE id=1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
