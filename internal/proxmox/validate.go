package proxmox

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	minVMID            = 100
	maxVMID            = 999999999
	maxVMIDDigits      = 9
	maxNodeLen         = 63
	maxSnapshotLen     = 40
	maxSnapshotDescLen = 512
	maxStorageLen      = 64
	maxUPIDLen         = 256
	fingerprintHexLen  = 64
)

// GuestType identifies the Proxmox virtualization type of a guest.
type GuestType string

const (
	// GuestQEMU represents a KVM/QEMU virtual machine.
	GuestQEMU GuestType = "qemu"
	// GuestLXC represents an LXC container.
	GuestLXC GuestType = "lxc"
)

// PowerAction identifies an allowed guest power state transition.
type PowerAction string

const (
	// ActionStart powers on a stopped guest.
	ActionStart PowerAction = "start"
	// ActionShutdown requests a graceful OS shutdown.
	ActionShutdown PowerAction = "shutdown"
	// ActionStop immediately halts a guest.
	ActionStop PowerAction = "stop"
	// ActionReboot gracefully restarts a running guest.
	ActionReboot PowerAction = "reboot"
)

// RRDTimeframe identifies an allowed Proxmox RRD metric aggregation window.
type RRDTimeframe string

const (
	// TimeframeHour requests the 1-hour RRD data window.
	TimeframeHour RRDTimeframe = "hour"
	// TimeframeDay requests the 24-hour RRD data window.
	TimeframeDay RRDTimeframe = "day"
)

// BackupMode identifies an allowed Proxmox vzdump backup mode.
type BackupMode string

const (
	// BackupModeSnapshot performs an online snapshot backup.
	BackupModeSnapshot BackupMode = "snapshot"
	// BackupModeSuspend temporarily suspends the guest during backup.
	BackupModeSuspend BackupMode = "suspend"
	// BackupModeStop stops the guest during backup.
	BackupModeStop BackupMode = "stop"
)

// BackupCompress identifies an allowed Proxmox vzdump compression algorithm.
type BackupCompress string

const (
	// BackupCompressZstd compresses backups using zstd.
	BackupCompressZstd BackupCompress = "zstd"
	// BackupCompressGzip compresses backups using gzip.
	BackupCompressGzip BackupCompress = "gzip"
	// BackupCompressLzo compresses backups using lzo.
	BackupCompressLzo BackupCompress = "lzo"
	// BackupCompressNone disables backup compression.
	BackupCompressNone BackupCompress = "0"
)

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isUPIDChar(b byte) bool {
	if isASCIILetter(b) || isASCIIDigit(b) {
		return true
	}
	switch b {
	case ':', '_', '@', '.', '!', '+', '-':
		return true
	default:
		return false
	}
}

// ValidateVMID checks that vmid falls within Proxmox's valid range [100, 999999999].
func ValidateVMID(vmid int) error {
	if vmid < minVMID || vmid > maxVMID {
		return fmt.Errorf("%w: VMID %d out of range [%d, %d]", ErrInvalidInput, vmid, minVMID, maxVMID)
	}
	return nil
}

// ParseVMID parses raw as a strict base-10 VMID without signs, spaces, or leading zeros.
func ParseVMID(raw string) (int, error) {
	if len(raw) == 0 || len(raw) > maxVMIDDigits {
		return 0, fmt.Errorf("%w: VMID must be 1 to %d ASCII digits", ErrInvalidInput, maxVMIDDigits)
	}
	if raw[0] == '0' {
		return 0, fmt.Errorf("%w: VMID cannot have a leading zero", ErrInvalidInput)
	}
	for i := 0; i < len(raw); i++ {
		if !isASCIIDigit(raw[i]) {
			return 0, fmt.Errorf("%w: VMID must contain ASCII digits only", ErrInvalidInput)
		}
	}
	vmid, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid VMID: %v", ErrInvalidInput, err)
	}
	if err := ValidateVMID(vmid); err != nil {
		return 0, err
	}
	return vmid, nil
}

// ValidateNode checks that node is a valid Proxmox node name (1..63 ASCII letters, digits, or hyphens,
// not starting or ending with a hyphen).
func ValidateNode(node string) error {
	if len(node) == 0 || len(node) > maxNodeLen {
		return fmt.Errorf("%w: node name length must be 1..%d", ErrInvalidInput, maxNodeLen)
	}
	if node[0] == '-' || node[len(node)-1] == '-' {
		return fmt.Errorf("%w: node name cannot start or end with '-'", ErrInvalidInput)
	}
	for i := 0; i < len(node); i++ {
		b := node[i]
		if !isASCIILetter(b) && !isASCIIDigit(b) && b != '-' {
			return fmt.Errorf("%w: node name contains invalid character", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateGuestType checks that t is an allowlisted Proxmox guest type ("qemu" or "lxc").
func ValidateGuestType(t GuestType) error {
	switch t {
	case GuestQEMU, GuestLXC:
		return nil
	default:
		return fmt.Errorf("%w: unsupported guest type %q", ErrInvalidInput, t)
	}
}

// ValidatePowerAction checks that a is an allowlisted guest power action.
func ValidatePowerAction(a PowerAction) error {
	switch a {
	case ActionStart, ActionShutdown, ActionStop, ActionReboot:
		return nil
	default:
		return fmt.Errorf("%w: unsupported power action %q", ErrInvalidInput, a)
	}
}

// ValidateRRDTimeframe checks that tf is an allowlisted RRD timeframe ("hour" or "day").
func ValidateRRDTimeframe(tf RRDTimeframe) error {
	switch tf {
	case TimeframeHour, TimeframeDay:
		return nil
	default:
		return fmt.Errorf("%w: unsupported RRD timeframe %q", ErrInvalidInput, tf)
	}
}

// SanitizeOriginURL parses raw, accepts only http or https schemes with a non-empty host,
// and returns scheme://host with userinfo, path, query, and fragment stripped.
// Returns "" on invalid or empty input.
func SanitizeOriginURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

// ValidateSnapshotName checks that name is 1..40 characters, starts with an ASCII letter,
// contains only ASCII letters, digits, underscores, or hyphens, and is not reserved ("current").
func ValidateSnapshotName(name string) error {
	if len(name) == 0 || len(name) > maxSnapshotLen {
		return fmt.Errorf("%w: snapshot name length must be 1..%d", ErrInvalidInput, maxSnapshotLen)
	}
	if strings.EqualFold(name, "current") {
		return fmt.Errorf("%w: snapshot name %q is reserved", ErrInvalidInput, name)
	}
	if !isASCIILetter(name[0]) {
		return fmt.Errorf("%w: snapshot name must start with an ASCII letter", ErrInvalidInput)
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !isASCIILetter(b) && !isASCIIDigit(b) && b != '_' && b != '-' {
			return fmt.Errorf("%w: snapshot name contains invalid character", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateSnapshotDescription checks that a snapshot description is at most 512 bytes
// and contains no NUL bytes. Empty descriptions are allowed.
func ValidateSnapshotDescription(desc string) error {
	if len(desc) > maxSnapshotDescLen {
		return fmt.Errorf("%w: snapshot description length must be <= %d", ErrInvalidInput, maxSnapshotDescLen)
	}
	if strings.ContainsRune(desc, '\x00') {
		return fmt.Errorf("%w: snapshot description cannot contain NUL byte", ErrInvalidInput)
	}
	return nil
}

// ValidateStorageName checks that storage is 1..64 characters, starts with an ASCII letter,
// contains only ASCII letters, digits, underscores, dots, or hyphens, and contains no "..".
func ValidateStorageName(storage string) error {
	if len(storage) == 0 || len(storage) > maxStorageLen {
		return fmt.Errorf("%w: storage name length must be 1..%d", ErrInvalidInput, maxStorageLen)
	}
	if !isASCIILetter(storage[0]) {
		return fmt.Errorf("%w: storage name must start with an ASCII letter", ErrInvalidInput)
	}
	if strings.Contains(storage, "..") {
		return fmt.Errorf("%w: storage name cannot contain \"..\"", ErrInvalidInput)
	}
	for i := 1; i < len(storage); i++ {
		b := storage[i]
		if !isASCIILetter(b) && !isASCIIDigit(b) && b != '_' && b != '.' && b != '-' {
			return fmt.Errorf("%w: storage name contains invalid character", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateBackupMode checks that mode is an allowlisted Proxmox backup mode.
func ValidateBackupMode(mode BackupMode) error {
	switch mode {
	case BackupModeSnapshot, BackupModeSuspend, BackupModeStop:
		return nil
	default:
		return fmt.Errorf("%w: unsupported backup mode %q", ErrInvalidInput, mode)
	}
}

// ValidateBackupCompress checks that compress is empty or an allowlisted Proxmox compression option.
func ValidateBackupCompress(compress BackupCompress) error {
	switch compress {
	case "", BackupCompressZstd, BackupCompressGzip, BackupCompressLzo, BackupCompressNone:
		return nil
	default:
		return fmt.Errorf("%w: unsupported backup compression %q", ErrInvalidInput, compress)
	}
}

// ValidateUPID checks that upid is a safe, well-formed Proxmox task UPID string.
func ValidateUPID(upid string) error {
	if len(upid) == 0 || len(upid) > maxUPIDLen {
		return fmt.Errorf("%w: UPID length must be 1..%d", ErrInvalidInput, maxUPIDLen)
	}
	if !strings.HasPrefix(upid, "UPID:") {
		return fmt.Errorf("%w: UPID must start with \"UPID:\"", ErrInvalidInput)
	}
	if strings.Contains(upid, "..") {
		return fmt.Errorf("%w: UPID cannot contain \"..\"", ErrInvalidInput)
	}
	for i := 0; i < len(upid); i++ {
		if !isUPIDChar(upid[i]) {
			return fmt.Errorf("%w: UPID contains invalid character", ErrInvalidInput)
		}
	}
	return nil
}

// NormalizeFingerprint strips colons and whitespace from a SHA-256 certificate fingerprint
// and decodes the remaining 64 hex characters into 32 raw bytes.
func NormalizeFingerprint(raw string) ([]byte, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == ':' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := b.String()
	if len(cleaned) != fingerprintHexLen {
		return nil, fmt.Errorf("%w: SHA-256 fingerprint must be %d hex characters", ErrInvalidInput, fingerprintHexLen)
	}
	decoded, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid hex in fingerprint: %v", ErrInvalidInput, err)
	}
	return decoded, nil
}

// buildPath constructs an upstream /api2/json path with every segment individually path-escaped.
func buildPath(segments ...string) string {
	if len(segments) == 0 {
		return "/api2/json"
	}
	var b strings.Builder
	b.WriteString("/api2/json")
	for _, seg := range segments {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(seg))
	}
	return b.String()
}
