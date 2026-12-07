package main

import (
	"fmt"
	"log"
	"strings"
	"unicode"
)

// auditLog emits one operator-security event. Call sites must only pass
// non-secret fields: device IDs, static reasons, counts and timestamps are
// fine; pairing codes, tickets, signatures, nonces and key material are not.
var auditLog = func(event string, kv ...any) {
	var b strings.Builder
	b.WriteString("audit: event=")
	b.WriteString(sanitizeAuditField(event))
	for i := 0; i+1 < len(kv); i += 2 {
		key, ok := kv[i].(string)
		if !ok {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(sanitizeAuditField(key))
		b.WriteByte('=')
		value := fmt.Sprint(kv[i+1])
		if key == "device_id" && !validAuditDeviceID(value) {
			value = "invalid"
		}
		b.WriteString(sanitizeAuditField(value))
	}
	log.Print(b.String())
}

func validAuditDeviceID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' {
			continue
		}
		return false
	}
	return true
}

func sanitizeAuditField(s string) string {
	const maxLen = 160
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if len(out) >= maxLen {
			break
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			out = append(out, '_')
		} else {
			out = append(out, r)
		}
	}
	return string(out)
}
