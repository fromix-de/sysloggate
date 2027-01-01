package store

import "strconv"

// facilityNames are the keywords of the facilities 0 to 15 of RFC 5424;
// 16 to 23 are local0 to local7.
var facilityNames = [...]string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
	"ftp", "ntp", "audit", "alert", "clock"}

var severityNames = [...]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// FacilityName returns the keyword of a facility; empty when it is unknown.
func FacilityName(facility int) string {
	switch {
	case facility >= 0 && facility < len(facilityNames):
		return facilityNames[facility]
	case facility >= 16 && facility <= 23:
		return "local" + strconv.Itoa(facility-16)
	}
	return ""
}

// SeverityName returns the keyword of a severity; empty when it is unknown.
func SeverityName(severity int) string {
	if severity < 0 || severity >= len(severityNames) {
		return ""
	}
	return severityNames[severity]
}

// String returns facility and severity as in a syslog configuration.
func (c Class) String() string { return FacilityName(c.Facility) + "." + SeverityName(c.Severity) }
