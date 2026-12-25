package inspect

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// maxTokenHeader bounds how much of a token header is decoded.
const maxTokenHeader = 1024

// unsignedToken reports whether s starts with a JSON Web Token whose header
// says it is not signed. Such a token proves nothing about who sent it, and
// sending one is a classic attempt to forge a session.
func unsignedToken(s string) bool {
	header, rest, found := strings.Cut(s, ".")
	if !found || len(header) > maxTokenHeader || !strings.Contains(rest, ".") {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(header, "="))
	if err != nil {
		return false
	}
	var parsed struct {
		Algorithm string `json:"alg"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return false
	}
	return strings.EqualFold(parsed.Algorithm, "none")
}
