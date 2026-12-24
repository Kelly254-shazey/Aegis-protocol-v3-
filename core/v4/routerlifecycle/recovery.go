package routerlifecycle

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RecoveryDocumentation records verified model/firmware recovery procedures.
type RecoveryDocumentation struct {
	SupportedMechanism       string   `json:"supported_mechanism"`
	RequiredAccess           string   `json:"required_access"`
	BackupLocation           string   `json:"backup_location"`
	Prerequisites            string   `json:"prerequisites"`
	RollbackSteps            []string `json:"rollback_steps"`
	FactoryResetImplications string   `json:"factory_reset_implications"`
	VendorRecoveryTools      string   `json:"vendor_recovery_tools"`
	KnownLimitations         []string `json:"known_limitations"`
}

// Validate checks that mandatory recovery documentation is complete before install.
func (d RecoveryDocumentation) Validate() error {
	if strings.TrimSpace(d.SupportedMechanism) == "" ||
		strings.TrimSpace(d.RequiredAccess) == "" ||
		strings.TrimSpace(d.BackupLocation) == "" ||
		strings.TrimSpace(d.Prerequisites) == "" ||
		len(d.RollbackSteps) == 0 ||
		strings.TrimSpace(d.FactoryResetImplications) == "" ||
		strings.TrimSpace(d.VendorRecoveryTools) == "" {
		return errors.New("incomplete recovery documentation; installation blocked")
	}
	return nil
}

// BackedUpFile describes one pre-existing file captured prior to Aegis edits.
type BackedUpFile struct {
	OriginalPath string      `json:"original_path"`
	BackupFile   string      `json:"backup_file"`
	SHA256       string      `json:"sha256"`
	Mode         os.FileMode `json:"mode"`
	Existed      bool        `json:"existed"`
}

// BackupManifest records scoped pre-install backups and created paths for clean reversal.
type BackupManifest struct {
	BackupID      string                `json:"backup_id"`
	CreatedAt     time.Time             `json:"created_at"`
	RootDir       string                `json:"root_dir"`
	BackupDir     string                `json:"backup_dir"`
	CreatedFiles  []string              `json:"created_files"`
	ModifiedFiles []BackedUpFile        `json:"modified_files"`
	RecoveryDoc   RecoveryDocumentation `json:"recovery_doc"`
}

// CreateScopedBackup snapshots ONLY targeted modified files with SHA-256 verification.
func CreateScopedBackup(rootDir, backupDir string, createdPaths, modifiedPaths []string, doc RecoveryDocumentation) (BackupManifest, error) {
	if err := doc.Validate(); err != nil {
		return BackupManifest{}, err
	}
	if rootDir == "" || backupDir == "" {
		return BackupManifest{}, errors.New("rootDir and backupDir are required")
	}
	cleanRoot := filepath.Clean(rootDir)
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return BackupManifest{}, err
	}
	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return BackupManifest{}, err
	}
	bm := BackupManifest{
		BackupID:    hex.EncodeToString(idBytes[:]),
		CreatedAt:   time.Now().UTC(),
		RootDir:     cleanRoot,
		BackupDir:   filepath.Clean(backupDir),
		RecoveryDoc: doc,
	}
	for _, p := range createdPaths {
		rel, err := ensureWithinRoot(cleanRoot, p)
		if err != nil {
			return BackupManifest{}, err
		}
		bm.CreatedFiles = append(bm.CreatedFiles, rel)
	}
	for idx, p := range modifiedPaths {
		rel, err := ensureWithinRoot(cleanRoot, p)
		if err != nil {
			return BackupManifest{}, err
		}
		abs := filepath.Join(cleanRoot, rel)
		info, err := os.Lstat(abs)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				bm.ModifiedFiles = append(bm.ModifiedFiles, BackedUpFile{OriginalPath: rel, Existed: false})
				continue
			}
			return BackupManifest{}, err
		}
		if !info.Mode().IsRegular() {
			return BackupManifest{}, fmt.Errorf("backup target is not regular file: %s", abs)
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			return BackupManifest{}, err
		}
		sum := sha256.Sum256(raw)
		backupName := fmt.Sprintf("%d-%s.bak", idx, hex.EncodeToString(sum[:8]))
		if err := os.WriteFile(filepath.Join(backupDir, backupName), raw, 0600); err != nil {
			return BackupManifest{}, err
		}
		bm.ModifiedFiles = append(bm.ModifiedFiles, BackedUpFile{
			OriginalPath: rel,
			BackupFile:   backupName,
			SHA256:       hex.EncodeToString(sum[:]),
			Mode:         info.Mode().Perm(),
			Existed:      true,
		})
	}
	rawMan, err := json.MarshalIndent(bm, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	if err := os.WriteFile(filepath.Join(backupDir, "backup-manifest.json"), rawMan, 0600); err != nil {
		return BackupManifest{}, err
	}
	return bm, nil
}

// RollbackScoped reverses ONLY files created or modified by Aegis, verifying backup hashes.
func RollbackScoped(rootDir string, bm BackupManifest) error {
	cleanRoot := filepath.Clean(rootDir)
	for _, rel := range bm.CreatedFiles {
		checked, err := ensureWithinRoot(cleanRoot, filepath.Join(cleanRoot, rel))
		if err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(cleanRoot, checked)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, mf := range bm.ModifiedFiles {
		checked, err := ensureWithinRoot(cleanRoot, filepath.Join(cleanRoot, mf.OriginalPath))
		if err != nil {
			return err
		}
		target := filepath.Join(cleanRoot, checked)
		if !mf.Existed {
			if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		raw, err := os.ReadFile(filepath.Join(bm.BackupDir, mf.BackupFile))
		if err != nil {
			return fmt.Errorf("read backup for %s: %w", mf.OriginalPath, err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != mf.SHA256 {
			return fmt.Errorf("backup checksum mismatch for %s", mf.OriginalPath)
		}
		if err := os.WriteFile(target, raw, mf.Mode); err != nil {
			return err
		}
	}
	return nil
}

func ensureWithinRoot(root, p string) (string, error) {
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, p)
	}
	rel, err := filepath.Rel(root, filepath.Clean(abs))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path escapes target root: %s", p)
	}
	return rel, nil
}
