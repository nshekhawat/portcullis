package inspect

import (
	"regexp"
	"strings"
)

// maxTextBytes bounds the text given to the classifier, which reads about 256
// tokens and would ignore the rest.
const maxTextBytes = 2 * 1024

// jwt matches a signed or unsigned token. Tokens carry no signal the classifier
// was trained on, only length; unsignedToken looks at them instead.
var jwt = regexp.MustCompile(`eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*`)

// Text renders the request as the single line the classifier was trained to
// read. Values are decoded, tokens are masked and white space is collapsed.
// Headers are left out: they would make every client's requests different
// without making them easier to judge, and the rules read them already.
func (v *View) Text() string {
	var b strings.Builder
	b.Grow(256)
	b.WriteString("method=")
	b.WriteString(v.Method)
	b.WriteString(" path=")
	b.WriteString(decode(v.RawPath, false))
	if v.RawQuery != "" {
		b.WriteString(" query=")
		writePairs(&b, v.RawQuery)
	}
	if len(v.Body) > 0 {
		b.WriteString(" body=")
		body := string(v.Body[:min(len(v.Body), maxTextBytes)])
		if v.ContentType == "application/x-www-form-urlencoded" {
			writePairs(&b, body)
		} else {
			b.WriteString(body)
		}
	}

	text := b.String()
	if len(text) > maxTextBytes {
		text = text[:maxTextBytes]
	}
	text = strings.Join(strings.Fields(strings.ToValidUTF8(text, "\uFFFD")), " ")
	return jwt.ReplaceAllString(text, "REDACTED_JWT")
}

// writePairs appends the decoded pairs of a query string or form body.
func writePairs(b *strings.Builder, raw string) {
	first := true
	eachPair(raw, func(name, value string) bool {
		if !first {
			b.WriteByte('&')
		}
		first = false
		b.WriteString(name)
		if value != "" {
			b.WriteByte('=')
			b.WriteString(value)
		}
		return b.Len() < maxTextBytes
	})
}
