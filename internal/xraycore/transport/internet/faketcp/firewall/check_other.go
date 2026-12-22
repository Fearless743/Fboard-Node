//go:build !windows && !darwin

package firewall

// CheckPlatformPreflight returns platform-specific startup warnings.
func CheckPlatformPreflight() []string {
	return nil
}
