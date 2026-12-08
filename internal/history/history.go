// Package history persists finished scans in a SQLite file outside the scanned repo.
package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
	_ "modernc.org/sqlite"
)

const (
	DefaultListLimit = 20
	MaxListLimit     = 100
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("history database path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create history directory: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open history database: %w", err)
	}
	db.SetMaxOpenConns(1)

	if err := db.PingContext(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("open history database: %w", err)
	}
	if _, err := db.ExecContext(context.Background(), `PRAGMA busy_timeout = 5000`); err != nil {
		db.Close()
		return nil, fmt.Errorf("configure history database: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func migrate(db *sql.DB) error {
	_, err := db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS scans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_path TEXT NOT NULL,
			started_at TEXT NOT NULL,
			finished_at TEXT NOT NULL,
			finding_count INTEGER NOT NULL,
			scanner_meta TEXT NOT NULL,
			findings TEXT NOT NULL
		)`)
	if err != nil {
		return fmt.Errorf("migrate history database: %w", err)
	}
	return nil
}

// Save inserts one finished scan and returns its row id.
func (s *Store) Save(ctx context.Context, report *domain.ScanReport) (int64, error) {
	if report == nil {
		return 0, fmt.Errorf("scan report is required")
	}
	meta := report.ScannerMeta
	if meta == nil {
		meta = map[string]string{}
	}
	findings := report.Findings
	if findings == nil {
		findings = []domain.Finding{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return 0, fmt.Errorf("encode scanner meta: %w", err)
	}
	findingsJSON, err := json.Marshal(findings)
	if err != nil {
		return 0, fmt.Errorf("encode findings: %w", err)
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO scans (target_path, started_at, finished_at, finding_count, scanner_meta, findings)
		VALUES (?, ?, ?, ?, ?, ?)`,
		report.Target.Path,
		report.StartedAt.UTC().Format(time.RFC3339Nano),
		report.FinishedAt.UTC().Format(time.RFC3339Nano),
		len(findings),
		string(metaJSON),
		string(findingsJSON),
	)
	if err != nil {
		return 0, fmt.Errorf("save scan: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("save scan: %w", err)
	}
	return id, nil
}

// Latest returns the newest saved scan, or nil when the database is empty.
func (s *Store) Latest(ctx context.Context) (*domain.ScanReport, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, target_path, started_at, finished_at, scanner_meta, findings
		FROM scans
		ORDER BY id DESC
		LIMIT 1`)
	var (
		id       int64
		target   string
		started  string
		finished string
		meta     string
		findings string
	)
	err := row.Scan(&id, &target, &started, &finished, &meta, &findings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load latest scan: %w", err)
	}
	report, err := decodeReport(id, target, started, finished, meta, findings)
	if err != nil {
		return nil, fmt.Errorf("load latest scan: %w", err)
	}
	return report, nil
}

// List returns scans newest first.
// A limit of zero or less uses the default. Values above the maximum are clamped.
func (s *Store) List(ctx context.Context, limit int) ([]domain.ScanSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, target_path, started_at, finished_at, finding_count
		FROM scans
		ORDER BY id DESC
		LIMIT ?`, NormalizeLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()

	var out []domain.ScanSummary
	for rows.Next() {
		var (
			item     domain.ScanSummary
			started  string
			finished string
		)
		if err := rows.Scan(&item.ID, &item.TargetPath, &started, &finished, &item.FindingCount); err != nil {
			return nil, fmt.Errorf("list scans: %w", err)
		}
		item.StartedAt, err = time.Parse(time.RFC3339Nano, started)
		if err != nil {
			return nil, fmt.Errorf("list scans: started_at: %w", err)
		}
		item.FinishedAt, err = time.Parse(time.RFC3339Nano, finished)
		if err != nil {
			return nil, fmt.Errorf("list scans: finished_at: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	if out == nil {
		out = []domain.ScanSummary{}
	}
	return out, nil
}

func NormalizeLimit(n int) int {
	if n <= 0 {
		return DefaultListLimit
	}
	if n > MaxListLimit {
		return MaxListLimit
	}
	return n
}

func decodeReport(id int64, target, started, finished, meta, findings string) (*domain.ScanReport, error) {
	startedAt, err := time.Parse(time.RFC3339Nano, started)
	if err != nil {
		return nil, fmt.Errorf("started_at: %w", err)
	}
	finishedAt, err := time.Parse(time.RFC3339Nano, finished)
	if err != nil {
		return nil, fmt.Errorf("finished_at: %w", err)
	}
	var scannerMeta map[string]string
	if err := json.Unmarshal([]byte(meta), &scannerMeta); err != nil {
		return nil, fmt.Errorf("scanner meta: %w", err)
	}
	var found []domain.Finding
	if err := json.Unmarshal([]byte(findings), &found); err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}
	if found == nil {
		found = []domain.Finding{}
	}
	return &domain.ScanReport{
		ID:          id,
		Target:      domain.ScanTarget{Path: target},
		StartedAt:   startedAt,
		FinishedAt:  finishedAt,
		Findings:    found,
		ScannerMeta: scannerMeta,
	}, nil
}
