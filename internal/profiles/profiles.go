// Package profiles holds recommended filter settings for common senders. A
// profile is a starting point: applying it copies the values into a group,
// where they can be changed.
package profiles

import (
	"context"
	"strings"

	"github.com/fromix-de/sysloggate/internal/store"
)

// Profile are the recommended settings for a kind of sender.
type Profile struct {
	Key       string
	Name      string
	Mode      store.Mode
	MaxSize   int
	RateLimit int
	// ID is that of a custom profile, 0 for one that comes with the program.
	ID int64
	// Hint explains what to configure on the sender. It is only set for a
	// custom profile; the others have the text profile.<Key>.hint.
	Hint string
}

// Policy returns the group policy of the profile.
func (p Profile) Policy() store.GroupPolicy {
	return store.GroupPolicy{Mode: p.Mode, MaxSize: p.MaxSize, RateLimit: p.RateLimit, Profile: p.Key}
}

// Message sizes: the limit of common senders, more for Windows events and
// firewall logs, whose messages carry many fields.
const (
	sizeDefault = 8 << 10
	sizeLarge   = 16 << 10
	sizeEvents  = store.MaxMessageSize
)

// Rate limits in messages per second and source.
const (
	rateDevice   = 100
	rateServer   = 500
	rateFirewall = 5000
)

// BuiltIn lists the profiles that come with the program in display order.
var BuiltIn = List{
	builtIn("openbsd", "OpenBSD syslogd", store.ModeRFC3164, sizeDefault, rateServer),
	builtIn("rsyslog", "Linux (rsyslog)", store.ModeRFC5424, sizeDefault, rateServer),
	builtIn("syslogng", "Linux/Unix (syslog-ng)", store.ModeRFC5424, sizeDefault, rateServer),
	builtIn("nxlog", "Windows Eventlog (NXLog)", store.ModeRFC5424, sizeEvents, rateServer),
	builtIn("fortigate", "Fortinet FortiGate", store.ModeTolerant, sizeLarge, rateFirewall),
	builtIn("paloalto", "Palo Alto Networks", store.ModeRFC3164, sizeLarge, rateFirewall),
	builtIn("sophos", "Sophos Firewall", store.ModeTolerant, sizeLarge, rateFirewall),
	builtIn("cisco", "Cisco IOS", store.ModeTolerant, sizeDefault, rateDevice),
	builtIn("aruba", "HPE Aruba Networking", store.ModeTolerant, sizeDefault, rateDevice),
	builtIn("lancom", "LANCOM Systems", store.ModeTolerant, sizeDefault, rateDevice),
}

func builtIn(key, name string, mode store.Mode, maxSize, rateLimit int) Profile {
	return Profile{Key: key, Name: name, Mode: mode, MaxSize: maxSize, RateLimit: rateLimit}
}

// List is a selection of profiles.
type List []Profile

// Find returns the profile with key.
func (l List) Find(key string) (Profile, bool) {
	for _, profile := range l {
		if profile.Key == key {
			return profile, true
		}
	}
	return Profile{}, false
}

// Custom returns the profiles created by administrators.
func Custom(ctx context.Context, q store.Queries) (List, error) {
	stored, err := q.ListCustomProfiles(ctx)
	if err != nil {
		return nil, err
	}
	list := make(List, 0, len(stored))
	for _, p := range stored {
		list = append(list, Profile{Key: p.Policy().Profile, Name: p.Name, Mode: p.Mode, MaxSize: p.MaxSize, RateLimit: p.RateLimit, ID: p.ID, Hint: p.Hint})
	}
	return list, nil
}

// All returns the custom profiles followed by the built-in ones.
func All(ctx context.Context, q store.Queries) (List, error) {
	custom, err := Custom(ctx, q)
	return append(custom, BuiltIn...), err
}

// Reserved reports whether a built-in profile has the name.
func Reserved(name string) bool {
	for _, profile := range BuiltIn {
		if strings.EqualFold(profile.Name, name) {
			return true
		}
	}
	return false
}
