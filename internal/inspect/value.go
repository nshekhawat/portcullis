package inspect

import (
	"strings"
)

// mark is a bitmask of the characters a value contains. Every rule names the
// marks it needs, so an ordinary value costs one scan and no regular expression.
type mark uint16

// Marks.
const (
	markQuote   mark = 1 << iota // ' or "
	markAngle                    // <
	markDollar                   // $
	markBrace                    // {
	markChain                    // ; | & ` or a line break
	markParen                    // (
	markDots                     // ..
	markColon                    // :
	markSpace                    // whitespace or a comment
	markSlash                    // / or \
	markPercent                  // %
	markNull                     // a zero byte
	markBracket                  // [
	markDigit                    // a digit, which only matters alongside others
)

// longValue is the length past which a value is treated as a document rather
// than a parameter.
const longValue = 512

// value is one decoded parameter in the forms the rules match against.
type value struct {
	// text is the decoded value, lower-cased.
	text string
	// flat is text with comments removed and whitespace collapsed, which undoes
	// the common ways of splitting a keyword sequence.
	flat  string
	marks mark
	// document marks prose and long text. People write about attacks, paste
	// code and publish HTML, so a match inside a document is only suspicious.
	document bool
}

// unmarked are payload fragments made only of ordinary characters.
var unmarked = []string{"169.254.", "lassLoader", "lassloader"}

// newValue prepares a decoded value. ok is false when nothing in it could match
// any rule.
func newValue(decoded string) (v value, ok bool) {
	marks := scan(decoded)
	if marks&^markDigit == 0 && !containsAny(decoded, unmarked) {
		return value{}, false
	}
	v = value{text: strings.ToLower(decoded), marks: marks}
	v.flat = flatten(v.text)
	v.document = len(decoded) > longValue || proseWords(v.flat) >= 2
	return v, true
}

// scan returns the marks present in s.
func scan(s string) mark {
	var m mark
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\'', '"':
			m |= markQuote
		case '<':
			m |= markAngle
		case '$':
			m |= markDollar
		case '{':
			m |= markBrace
		case ';', '|', '&', '`':
			m |= markChain
		case '\n', '\r':
			m |= markChain | markSpace
		case '(':
			m |= markParen
		case '.':
			if i+1 < len(s) && s[i+1] == '.' {
				m |= markDots
			}
		case ':':
			m |= markColon
		case ' ', '\t', '\v', '\f':
			m |= markSpace
		case '/', '\\':
			m |= markSlash
			if i+1 < len(s) && s[i+1] == '*' {
				m |= markSpace
			}
		case '%':
			m |= markPercent
		case 0:
			m |= markNull
		case '[':
			m |= markBracket
		default:
			if '0' <= c && c <= '9' {
				m |= markDigit
			}
		}
	}
	return m
}

// flatten drops comments and collapses every run of whitespace to one space.
// A versioned comment (/*!50000union*/) runs on MySQL, so its content is kept.
func flatten(s string) string {
	if !strings.ContainsAny(s, "\t\n\v\f\r\u00a0") && !strings.Contains(s, "  ") && !strings.Contains(s, "*") {
		return strings.TrimSpace(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	space := false
	write := func(c byte) {
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteByte(c)
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == ' ' || c >= '\t' && c <= '\r':
			space = true
		case c == 0xc2 && i+1 < len(s) && s[i+1] == 0xa0: // no-break space
			space = true
			i++
		case c == '/' && strings.HasPrefix(s[i:], "/*!"):
			space = true
			i += 2
			for i+1 < len(s) && '0' <= s[i+1] && s[i+1] <= '9' {
				i++
			}
		case c == '/' && strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				// An unterminated comment is a payload's tail; keep the opener so
				// the comment-tail rule can see it.
				write('/')
				write('*')
				return b.String()
			}
			space = true
			i += end + 3
		case c == '*' && i+1 < len(s) && s[i+1] == '/':
			space = true
			i++
		default:
			write(c)
		}
	}
	return b.String()
}

// functionWords are common English words that do not occur in SQL, shell or
// template payloads.
var functionWords = map[string]bool{
	"the": true, "a": true, "an": true, "to": true, "of": true, "for": true, "with": true,
	"this": true, "that": true, "it": true, "you": true, "we": true, "my": true, "your": true,
	"how": true, "what": true, "why": true, "are": true, "was": true, "can": true, "be": true,
	"when": true, "use": true, "using": true, "does": true, "do": true, "should": true,
	"have": true, "will": true, "our": true, "they": true, "me": true, "please": true,
}

// proseWords counts function words in s, stopping once the answer is clear.
func proseWords(s string) int {
	count := 0
	for s != "" && count < 2 {
		var word string
		word, s, _ = strings.Cut(s, " ")
		if functionWords[strings.Trim(word, ".,!?")] {
			count++
		}
	}
	return count
}
