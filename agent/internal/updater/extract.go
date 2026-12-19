package updater

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

const maxExtractedBinaryBytes int64 = 128 * 1024 * 1024

// VerifyFileSHA256 verifies a file on disk matches the exact expected byte size and lowercase hex SHA-256.
func VerifyFileSHA256(path string, expectedSize int64, expectedSHA256 string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() != expectedSize {
		return fmt.Errorf("artifact size mismatch: got %d bytes, expected %d", info.Size(), expectedSize)
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if actual != want {
		return fmt.Errorf("artifact sha256 mismatch: got %s, expected %s", actual, want)
	}
	return nil
}

// ExtractAgentBinary extracts the kavach-agent executable from a downloaded artifact
// ("binary", "tar.gz", or "zip") to stagedPath with mode 0755 using strict size bounds.
func ExtractAgentBinary(artifactPath, packageType, targetOS, stagedPath string) error {
	targetNames := map[string]struct{}{
		"kavach-agent": {},
	}
	if strings.EqualFold(targetOS, "windows") {
		targetNames = map[string]struct{}{
			"kavach-agent.exe": {},
		}
	}

	switch strings.ToLower(strings.TrimSpace(packageType)) {
	case "binary":
		return copyFileAtomicMode(artifactPath, stagedPath, 0o755)
	case "tar.gz":
		return extractFromTarGz(artifactPath, targetNames, stagedPath)
	case "zip":
		return extractFromZip(artifactPath, targetNames, stagedPath)
	default:
		return fmt.Errorf("unsupported package_type %q for auto-update extraction", packageType)
	}
}

func extractFromTarGz(archivePath string, targetNames map[string]struct{}, stagedPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleaned := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, "/") {
			continue
		}
		base := path.Base(cleaned)
		if _, ok := targetNames[base]; !ok {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > maxExtractedBinaryBytes {
			return fmt.Errorf("tar binary entry %q size %d out of bounds", hdr.Name, hdr.Size)
		}
		return writeStreamExact(tr, hdr.Size, stagedPath, 0o755)
	}
	return fmt.Errorf("kavach-agent binary not found inside tar.gz archive")
}

func extractFromZip(archivePath string, targetNames map[string]struct{}, stagedPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer zr.Close()

	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		cleaned := path.Clean(strings.ReplaceAll(zf.Name, "\\", "/"))
		if strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, "/") {
			continue
		}
		base := strings.ToLower(path.Base(cleaned))
		if _, ok := targetNames[base]; !ok {
			continue
		}
		if zf.UncompressedSize64 == 0 || zf.UncompressedSize64 > uint64(maxExtractedBinaryBytes) {
			return fmt.Errorf("zip binary entry %q size %d out of bounds", zf.Name, zf.UncompressedSize64)
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		err = writeStreamExact(rc, int64(zf.UncompressedSize64), stagedPath, 0o755)
		_ = rc.Close()
		return err
	}
	return fmt.Errorf("kavach-agent binary not found inside zip archive")
}

func writeStreamExact(r io.Reader, expectedSize int64, dstPath string, mode os.FileMode) error {
	tmpPath := dstPath + ".tmp"
	_ = os.Remove(tmpPath)

	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	n, err := io.Copy(out, io.LimitReader(r, maxExtractedBinaryBytes+1))
	if err != nil {
		_ = out.Close()
		return err
	}
	if n != expectedSize || n > maxExtractedBinaryBytes {
		_ = out.Close()
		return fmt.Errorf("extracted binary size %d != expected %d", n, expectedSize)
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func copyFileAtomicMode(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if info.Size() <= 0 || info.Size() > maxExtractedBinaryBytes {
		return fmt.Errorf("binary size %d out of bounds", info.Size())
	}
	return writeStreamExact(src, info.Size(), dstPath, mode)
}
