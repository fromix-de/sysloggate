// Package redact blackens sensitive data in the text of messages before the
// web interface shows it. It recognizes common notations; a text in an
// unknown notation stays as it is.
package redact

import (
	"regexp"
	"slices"
	"strings"
)

// Mask replaces a sensitive value. Its length tells nothing about the value.
const Mask = "█████"

// value matches what follows a key: a quoted value, also with escaped quotes
// as in JSON within a text, or an unquoted one up to the characters in stop.
func value(stop string) string {
	return `(?:\\+["']([^"'\\]*)|"((?:[^"\\]|\\.)*)|'([^']*)|([^\s"'\\` + stop + `][^\s` + stop + `]*))`
}

// assign matches the end of a key, the sign and the space before the value.
const assign = `(?:\\*["'])?\s*(?:=>|[:=])\s*`

const (
	secretWords = `pass(?:word|wd|phrase|code)|passwd|secret|token|credentials?|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|community|pre-?shared-?key|psk|kennwort|passwort`
	userWords   = `[a-z_.-]*user(?:[ _-]?(?:name|id))?|[a-z_.-]*(?:login|logon)[_-]?name|logname|login|acct|[a-z_-]*account[ _-]?name|benutzer(?:name)?|kontoname`
)

// rule masks the groups of a pattern.
type rule struct {
	pattern *regexp.Regexp
	// valid checks a value, if set.
	valid func(string) bool
}

// The rules run in this order: the first ones cover the longest values.
var rules = []rule{
	{pattern: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----(.*?)(?:-----END|$)`)},
	{pattern: regexp.MustCompile(`(?i)\b(?:authorization|(?:set-)?cookie)` + assign + `\\*["']?([^"'\\\r\n]+)`)},
	{pattern: regexp.MustCompile(`(?i)\bbearer\s+([\w.~+/=-]{12,})`)},
	{pattern: regexp.MustCompile(`://([^/\s:@"']+):([^/\s@"']+)@`)},
	{pattern: regexp.MustCompile(`\b(eyJ[\w-]+\.[\w-]+\.[\w-]*|AKIA[0-9A-Z]{16}|gh[pousr]_\w{20,}|xox[abprs]-[\w-]+)`)},
	{pattern: regexp.MustCompile(`(?i)(?:` + secretWords + `)[\w-]*` + assign + value(`&`))},
	// PWD is also the working directory in messages of sudo.
	{pattern: regexp.MustCompile(`(?i)pwd` + assign + value(`&`)), valid: func(value string) bool { return !strings.HasPrefix(value, "/") }},
	{pattern: regexp.MustCompile(`(?i)\b(?:pass|pin)` + assign + value(`&`))},
	{pattern: regexp.MustCompile(`(?i)\s--?(?:` + secretWords + `|pass|pwd)\s+(\S+)`)},
	{pattern: regexp.MustCompile(`(?i)\b(?:` + userWords + `)` + assign + value(`,;&)}\]`))},
	{pattern: regexp.MustCompile(`([\w.%+-]+@[\w-]+(?:\.[\w-]+)+)`)},
	{pattern: regexp.MustCompile(`(?i)\b(?:for|of|invalid|illegal|authenticating|unknown|by|from|to|as) user ["']?(` + name + `)`), valid: isName},
	{pattern: regexp.MustCompile(`(?i)\buser ["']?(` + name + `)["']? (?:from|not allowed|logged|authenticated|connected|disconnected)\b`), valid: isName},
	{pattern: regexp.MustCompile(`(?i)\b(?:password|publickey|keyboard-interactive(?:/pam)?|gssapi[\w-]*|hostbased|none) for (` + name + `) from\b`), valid: isName},
	{pattern: regexp.MustCompile(`\bby (` + name + `)\(uid=`)},
	{pattern: regexp.MustCompile(`(?:^|[\s:])(` + name + `) : (?:[^;]{1,80} ; )?TTY=`)},
	{pattern: regexp.MustCompile(`(?:^|[\s:])(` + name + `) to (` + name + `) on (?:/dev/|tty|pts)`)},
	// doas(1)
	{pattern: regexp.MustCompile(`(?:^|[\s:])(` + name + `) ran command .* as (` + name + `) from `)},
	{pattern: regexp.MustCompile(`\b(?:failed auth|command not permitted) for (` + name + `)`)},
	{pattern: regexp.MustCompile(`(?i)(?:/home/|/Users/|\\Users\\+)([^/\\\s"':;,]+)`)},
	{pattern: regexp.MustCompile(`\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)\b`), valid: isIBAN},
	{pattern: regexp.MustCompile(`\b([3-6]\d{3}(?:[ -]?\d){9,15})\b`), valid: isCard},
}

// name matches a user name and leaves out punctuation at its end.
const name = `[\p{L}\p{N}_](?:[\p{L}\p{N}_.@\\$+-]*[\p{L}\p{N}_$])?`

// noNames are words that follow "user" in a sentence.
var noNames = []string{"is", "not", "has", "was", "name", "id", "account", "login", "logon", "logout", "authentication", "session", "request",
	"successfully", "already", "failed", "does", "with", "from", "and", "or", "in", "on", "at"}

func isName(word string) bool { return !slices.Contains(noNames, strings.ToLower(word)) }

// Text returns text with the sensitive values masked.
func Text(text string) string {
	for _, rule := range rules {
		text = rule.apply(text)
	}
	return text
}

func (r rule) apply(text string) string {
	matches := r.pattern.FindAllStringSubmatchIndex(text, -1)
	if matches == nil {
		return text
	}
	var masked strings.Builder
	end := 0
	for _, match := range matches {
		for group := 2; group < len(match); group += 2 {
			from, to := match[group], match[group+1]
			if from < 0 || from == to || r.valid != nil && !r.valid(text[from:to]) {
				continue
			}
			masked.WriteString(text[end:from])
			masked.WriteString(Mask)
			end = to
		}
	}
	masked.WriteString(text[end:])
	return masked.String()
}

// isCard checks the length and the Luhn digit of a card number.
func isCard(number string) bool {
	sum, count := 0, 0
	for i := len(number) - 1; i >= 0; i-- {
		if number[i] < '0' || number[i] > '9' {
			continue
		}
		digit := int(number[i] - '0')
		if count%2 == 1 {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		count++
	}
	return count >= 13 && count <= 19 && sum%10 == 0
}

// isIBAN checks the check digits of an account number.
func isIBAN(number string) bool {
	number = strings.ReplaceAll(number, " ", "")
	if len(number) < 15 || len(number) > 34 {
		return false
	}
	rest := 0
	for _, char := range number[4:] + number[:4] {
		if char >= 'A' {
			rest = (rest*100 + int(char-'A') + 10) % 97
		} else {
			rest = (rest*10 + int(char-'0')) % 97
		}
	}
	return rest == 1
}
