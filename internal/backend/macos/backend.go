package macos

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/iFurySt/sandbox-local/internal/fsx"
	"github.com/iFurySt/sandbox-local/internal/model"
)

const sandboxExecPath = "/usr/bin/sandbox-exec"

var exactFilePermissionsSupported = sync.OnceValue(func() bool {
	profile := "(version 1)\n(allow default)\n(allow file-read* (vnode-type REGULAR-FILE))\n"
	return exec.Command(sandboxExecPath, "-p", profile, "/usr/bin/true").Run() == nil
})

type Backend struct{}

func New() Backend {
	return Backend{}
}

func (Backend) Name() string {
	return "macos-seatbelt"
}

func (Backend) Platform() string {
	return "darwin"
}

func (b Backend) Check(context.Context) model.CapabilityReport {
	report := model.CapabilityReport{
		Backend:      b.Name(),
		Platform:     b.Platform(),
		Available:    true,
		Sandboxed:    true,
		NetworkModes: []string{string(model.NetworkOffline), string(model.NetworkAllowlist), string(model.NetworkOpen)},
	}
	if _, err := os.Stat(sandboxExecPath); err != nil {
		report.Available = false
		report.Sandboxed = false
		report.Missing = append(report.Missing, sandboxExecPath)
	} else if supportsExactFilePermissions() {
		report.ExactFilePermissions = true
	} else {
		report.Notes = append(report.Notes, "Seatbelt vnode-type REGULAR-FILE filter is unavailable")
	}
	return report
}

func (b Backend) Prepare(_ context.Context, req model.Request) (model.PreparedCommand, model.Cleanup, error) {
	if len(req.Command) == 0 {
		return model.PreparedCommand{}, nil, fmt.Errorf("command is required")
	}
	cwd := req.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return model.PreparedCommand{}, nil, err
		}
	}
	absCwd, err := fsx.Abs(cwd, "")
	if err != nil {
		return model.PreparedCommand{}, nil, err
	}
	policy, err := buildProfile(req.Policy, absCwd, req.ManagedProxyPort)
	if err != nil {
		return model.PreparedCommand{}, nil, err
	}
	command := []string{sandboxExecPath, "-p", policy}
	command = append(command, req.Command...)
	return model.PreparedCommand{
		Backend:  b.Name(),
		Platform: b.Platform(),
		Command:  command,
		Cwd:      absCwd,
		Env:      cloneMap(req.Env),
	}, nil, nil
}

func buildProfile(policy model.Policy, cwd string, managedProxyPort int) (string, error) {
	if err := policy.Seatbelt.Validate(); err != nil {
		return "", err
	}
	writeAllow, err := fsx.AbsList(policy.Filesystem.WriteAllow, cwd)
	if err != nil {
		return "", err
	}
	writeDeny, err := fsx.AbsList(policy.Filesystem.WriteDeny, cwd)
	if err != nil {
		return "", err
	}
	readDeny, err := fsx.AbsList(policy.Filesystem.ReadDeny, cwd)
	if err != nil {
		return "", err
	}
	readMasks, err := resolveFileMasks(policy.Filesystem.ReadMasks, cwd)
	if err != nil {
		return "", err
	}
	writeMasks, err := resolveFileMasks(policy.Filesystem.WriteMasks, cwd)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	if policy.Seatbelt.DefaultAction == model.SeatbeltDefaultAllow {
		// Preserve resource fences when other OS operations are allowed by default.
		sb.WriteString("(allow default)\n(deny file-read*)\n(deny file-write*)\n(deny network*)\n")
	} else {
		sb.WriteString("(deny default)\n")
	}
	sb.WriteString("(allow process*)\n")
	sb.WriteString("(allow sysctl-read)\n")
	writeReadAllowRule(&sb, readDeny, readMasks)
	writeScopedDirectoryWriteMetadataRules(&sb, writeAllow, writeDeny, readDeny, writeMasks)
	writeExactFileReadMetadataRules(&sb, readDeny, readMasks)
	writeExactFileWriteReadMetadataRules(&sb, writeAllow, writeDeny, readDeny, writeMasks)
	sb.WriteString("(allow file-write-data (literal \"/dev/null\"))\n")
	for _, path := range writeAllow {
		writePathAllowRule(&sb, "file-write*", path, writeDeny, writeMasks)
	}
	writeExactFileWriteRules(&sb, writeAllow, writeDeny, writeMasks)
	switch policy.Network.Mode {
	case "", model.NetworkOffline:
	case model.NetworkAllowlist:
		if managedProxyPort <= 0 {
			return "", fmt.Errorf("network allowlist requires a managed proxy port")
		}
		sb.WriteString(networkProxyPolicy(managedProxyPort))
	case model.NetworkOpen:
		sb.WriteString(networkOpenPolicy())
	default:
		return "", fmt.Errorf("unsupported network mode %q", policy.Network.Mode)
	}
	return sb.String(), nil
}

type resolvedFileMask struct {
	root             string
	allowFiles       []string
	allowDirectories []string
}

func resolveFileMasks(masks []model.FileMask, cwd string) ([]resolvedFileMask, error) {
	resolved := make([]resolvedFileMask, 0, len(masks))
	for _, mask := range masks {
		root, err := canonicalExistingDirectory(mask.Root, cwd)
		if err != nil {
			return nil, fmt.Errorf("file mask root %q: %w", mask.Root, err)
		}
		files := make([]string, 0, len(mask.AllowFiles))
		for _, file := range mask.AllowFiles {
			canonical, err := canonicalExistingRegularFile(file, cwd)
			if err != nil {
				return nil, fmt.Errorf("file mask allow file %q: %w", file, err)
			}
			if !isDescendant(root, canonical) {
				return nil, fmt.Errorf("file mask allow file %q is outside root %q", file, mask.Root)
			}
			files = append(files, canonical)
		}
		directories := make([]string, 0, len(mask.AllowDirectories))
		for _, directory := range mask.AllowDirectories {
			canonical, err := canonicalExistingDirectory(directory, cwd)
			if err != nil {
				return nil, fmt.Errorf("file mask allow directory %q: %w", directory, err)
			}
			if !isDescendant(root, canonical) {
				return nil, fmt.Errorf("file mask allow directory %q is outside root %q", directory, mask.Root)
			}
			directories = append(directories, canonical)
		}
		resolved = append(resolved, resolvedFileMask{
			root:             root,
			allowFiles:       fsx.Dedup(files),
			allowDirectories: fsx.Dedup(directories),
		})
	}
	return resolved, nil
}

func canonicalExistingDirectory(path string, cwd string) (string, error) {
	canonical, info, err := canonicalExistingPath(path, cwd)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("must be a directory")
	}
	return canonical, nil
}

func canonicalExistingRegularFile(path string, cwd string) (string, error) {
	canonical, info, err := canonicalExistingPath(path, cwd)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("must be a regular file")
	}
	return canonical, nil
}

func canonicalExistingPath(path string, cwd string) (string, os.FileInfo, error) {
	if path == "" {
		return "", nil, fmt.Errorf("must not be empty")
	}
	expanded := fsx.Expand(path)
	if !filepath.IsAbs(expanded) {
		expanded = filepath.Join(cwd, expanded)
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", nil, err
	}
	abs = filepath.Clean(abs)
	info, err := os.Lstat(abs)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("must not be a symlink")
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", nil, err
	}
	if canonical != abs {
		return "", nil, fmt.Errorf("must be canonical without symlink ancestors")
	}
	return canonical, info, nil
}

func isDescendant(root string, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func writeReadAllowRule(sb *strings.Builder, readDeny []string, masks []resolvedFileMask) {
	sb.WriteString("(allow file-read*")
	if len(readDeny) > 0 || len(masks) > 0 {
		sb.WriteString(" (require-all")
		writePathExclusions(sb, readDeny)
		writeMaskAccessConditions(sb, masks)
		sb.WriteString(")")
	}
	sb.WriteString(")\n")
}

func writePathAllowRule(sb *strings.Builder, operation string, path string, exclusions []string, masks []resolvedFileMask) {
	writePathAllowMatcher(sb, operation, "literal", path, exclusions, masks)
	writePathAllowMatcher(sb, operation, "subpath", path, exclusions, masks)
}

func writePathAllowMatcher(sb *strings.Builder, operation string, matcher string, path string, exclusions []string, masks []resolvedFileMask) {
	sb.WriteString("(allow ")
	sb.WriteString(operation)
	sb.WriteString(" (require-all (")
	sb.WriteString(matcher)
	sb.WriteString(" ")
	sb.WriteString(sbplString(path))
	sb.WriteString(")")
	writePathExclusions(sb, exclusions)
	writeMaskDirectoryAccessConditions(sb, masks)
	sb.WriteString("))\n")
}

func writeExactFileWriteRules(sb *strings.Builder, writeAllow []string, writeDeny []string, masks []resolvedFileMask) {
	seen := map[string]struct{}{}
	for _, mask := range masks {
		for _, path := range mask.allowFiles {
			if !isAllowedPath(writeAllow, path) || isAllowedPath(writeDeny, path) || !allowedByAllMasks(path, masks) {
				continue
			}
			if _, ok := seen[path]; ok {
				continue
			}
			seen[path] = struct{}{}
			sb.WriteString("(allow file-write-data (require-all")
			writeExactRegularFileCondition(sb, path)
			writePathExclusions(sb, writeDeny)
			writeMaskAccessConditions(sb, masks)
			sb.WriteString("))\n")
		}
	}
}

// A metadata grant is required for normal write workflows such as touch. It
// remains bounded by the original write scope and the same directory masks as
// file-write*, so it cannot read file content or enumerate a masked directory.
func writeScopedDirectoryWriteMetadataRules(sb *strings.Builder, writeAllow, writeDeny, readDeny []string, masks []resolvedFileMask) {
	hasDirectories := slices.ContainsFunc(masks, func(mask resolvedFileMask) bool {
		return len(mask.allowDirectories) != 0
	})
	if !hasDirectories {
		return
	}
	for _, path := range writeAllow {
		writeScopedDirectoryWriteMetadataRule(sb, "literal", path, writeDeny, readDeny, masks)
		writeScopedDirectoryWriteMetadataRule(sb, "subpath", path, writeDeny, readDeny, masks)
	}
}

func writeScopedDirectoryWriteMetadataRule(sb *strings.Builder, matcher, path string, writeDeny, readDeny []string, masks []resolvedFileMask) {
	sb.WriteString("(allow file-read-metadata (require-all (")
	sb.WriteString(matcher)
	sb.WriteString(" ")
	sb.WriteString(sbplString(path))
	sb.WriteString(")")
	writePathExclusions(sb, writeDeny)
	writePathExclusions(sb, readDeny)
	writeDirectoryScopeConditions(sb, masks)
	writeMaskDirectoryAccessConditions(sb, masks)
	sb.WriteString("))\n")
}

func isAllowedPath(roots []string, path string) bool {
	for _, root := range roots {
		if root == path || isDescendant(root, path) {
			return true
		}
	}
	return false
}

func writeExactRegularFileCondition(sb *strings.Builder, path string) {
	sb.WriteString(" (require-all (literal ")
	sb.WriteString(sbplString(path))
	sb.WriteString(") (vnode-type REGULAR-FILE))")
}

func writeExactDirectoryCondition(sb *strings.Builder, path string) {
	sb.WriteString(" (require-all (literal ")
	sb.WriteString(sbplString(path))
	sb.WriteString(") (vnode-type DIRECTORY))")
}

func writeStrictDirectoryDescendantCondition(sb *strings.Builder, path string) {
	sb.WriteString(" (require-all (subpath ")
	sb.WriteString(sbplString(path))
	sb.WriteString(") (require-not (literal ")
	sb.WriteString(sbplString(path))
	sb.WriteString(")))")
}

func supportsExactFilePermissions() bool {
	return exactFilePermissionsSupported()
}

func writeExactFileReadMetadataRules(sb *strings.Builder, readDeny []string, masks []resolvedFileMask) {
	seen := map[string]struct{}{}
	for _, mask := range masks {
		for _, file := range mask.allowFiles {
			if isAllowedPath(readDeny, file) || !allowedByAllMasks(file, masks) {
				continue
			}
			writeAncestorReadMetadataRules(sb, seen, readDeny, mask.root, file)
		}
		for _, directory := range mask.allowDirectories {
			if isAllowedPath(readDeny, directory) || !allowedByAllMasks(directory, masks) {
				continue
			}
			writeAncestorReadMetadataRules(sb, seen, readDeny, mask.root, directory)
		}
	}
}

func writeExactFileWriteReadMetadataRules(sb *strings.Builder, writeAllow, writeDeny, readDeny []string, masks []resolvedFileMask) {
	seen := map[string]struct{}{}
	for _, mask := range masks {
		for _, file := range mask.allowFiles {
			if !isAllowedPath(writeAllow, file) || isAllowedPath(writeDeny, file) || isAllowedPath(readDeny, file) || !allowedByAllMasks(file, masks) {
				continue
			}
			if _, ok := seen[file]; !ok {
				seen[file] = struct{}{}
				sb.WriteString("(allow file-read-metadata")
				writeExactRegularFileCondition(sb, file)
				sb.WriteString(")\n")
			}
			writeAncestorReadMetadataRules(sb, seen, readDeny, mask.root, file)
		}
		for _, directory := range mask.allowDirectories {
			if !isAllowedPath(writeAllow, directory) || isAllowedPath(writeDeny, directory) || isAllowedPath(readDeny, directory) || !allowedByAllMasks(directory, masks) {
				continue
			}
			writeAncestorReadMetadataRules(sb, seen, readDeny, mask.root, directory)
		}
	}
}

func writeAncestorReadMetadataRules(sb *strings.Builder, seen map[string]struct{}, readDeny []string, root string, file string) {
	for path := filepath.Dir(file); ; path = filepath.Dir(path) {
		if !isAllowedPath(readDeny, path) {
			if _, ok := seen[path]; !ok {
				seen[path] = struct{}{}
				sb.WriteString("(allow file-read-metadata (require-all (literal ")
				sb.WriteString(sbplString(path))
				sb.WriteString(") (vnode-type DIRECTORY)))\n")
			}
		}
		if path == root || path == filepath.Dir(path) {
			break
		}
	}
}

func allowedByAllMasks(path string, masks []resolvedFileMask) bool {
	for _, mask := range masks {
		if path != mask.root && !isDescendant(mask.root, path) {
			continue
		}
		if slices.Contains(mask.allowFiles, path) || isAllowedPath(mask.allowDirectories, path) {
			continue
		}
		return false
	}
	return true
}

func writeMaskAccessConditions(sb *strings.Builder, masks []resolvedFileMask) {
	for _, mask := range masks {
		sb.WriteString(" (require-any")
		sb.WriteString(" (require-all")
		writePathExclusions(sb, []string{mask.root})
		sb.WriteString(")")
		for _, path := range mask.allowFiles {
			writeExactRegularFileCondition(sb, path)
		}
		for _, path := range mask.allowDirectories {
			writeExactDirectoryCondition(sb, path)
			writeStrictDirectoryDescendantCondition(sb, path)
		}
		sb.WriteString(")")
	}
}

func writeMaskDirectoryAccessConditions(sb *strings.Builder, masks []resolvedFileMask) {
	for _, mask := range masks {
		sb.WriteString(" (require-any")
		sb.WriteString(" (require-all")
		writePathExclusions(sb, []string{mask.root})
		sb.WriteString(")")
		for _, path := range mask.allowDirectories {
			writeExactDirectoryCondition(sb, path)
			writeStrictDirectoryDescendantCondition(sb, path)
		}
		sb.WriteString(")")
	}
}

// Write-only metadata is only needed below an approved directory. Paths that
// merely fall outside another mask keep their ordinary write behavior but do
// not gain read metadata through this special rule.
func writeDirectoryScopeConditions(sb *strings.Builder, masks []resolvedFileMask) {
	sb.WriteString(" (require-any")
	for _, mask := range masks {
		for _, path := range mask.allowDirectories {
			writeExactDirectoryCondition(sb, path)
			writeStrictDirectoryDescendantCondition(sb, path)
		}
	}
	sb.WriteString(")")
}

func writePathExclusions(sb *strings.Builder, paths []string) {
	for _, path := range paths {
		sb.WriteString(" (require-not (literal ")
		sb.WriteString(sbplString(path))
		sb.WriteString("))")
		sb.WriteString(" (require-not (subpath ")
		sb.WriteString(sbplString(path))
		sb.WriteString("))")
	}
}

func networkProxyPolicy(port int) string {
	var sb strings.Builder
	sb.WriteString("(allow network-outbound (remote ip \"localhost:")
	sb.WriteString(fmt.Sprintf("%d", port))
	sb.WriteString("\"))\n")
	sb.WriteString(networkPlatformPolicy())
	return sb.String()
}

func networkOpenPolicy() string {
	var sb strings.Builder
	sb.WriteString("(allow network*)\n")
	sb.WriteString(networkPlatformPolicy())
	return sb.String()
}

func networkPlatformPolicy() string {
	var sb strings.Builder
	sb.WriteString("(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))\n")
	sb.WriteString("(allow mach-lookup\n")
	for _, service := range []string{
		"com.apple.bsd.dirhelper",
		"com.apple.SecurityServer",
		"com.apple.networkd",
		"com.apple.ocspd",
		"com.apple.trustd.agent",
		"com.apple.SystemConfiguration.DNSConfiguration",
		"com.apple.SystemConfiguration.configd",
		"com.apple.system.opendirectoryd.membership",
	} {
		sb.WriteString("  (global-name ")
		sb.WriteString(sbplString(service))
		sb.WriteString(")\n")
	}
	sb.WriteString(")\n")
	sb.WriteString("(allow sysctl-read (sysctl-name-regex #\"^net\\\\.routetable\"))\n")
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		sb.WriteString("(allow file-write* (subpath ")
		sb.WriteString(sbplString(cacheDir))
		sb.WriteString("))\n")
	}
	return sb.String()
}

func sbplString(value string) string {
	escaped := strings.ReplaceAll(value, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func cloneMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
