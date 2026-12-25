package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// View is the part of a request that inspection and scoring look at. It is
// captured once, before the request is proxied, and shared by both.
//
// Everything in it is untrusted client input: it is matched and scored, never
// logged or stored.
type View struct {
	Method   string
	Path     string // decoded
	RawPath  string // as sent
	RawQuery string
	Header   http.Header
	// Body holds at most the first MaxBodyBytes of a textual body.
	Body []byte
	// ContentType is the media type without parameters, lower-cased.
	ContentType string
}

// Capture reads what inspection needs from a request. When the body is textual
// it buffers up to maxBody bytes of it and puts them back, so the next handler
// still reads the complete body.
func Capture(r *http.Request, maxBody int) *View {
	v := &View{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawPath:  r.URL.EscapedPath(),
		RawQuery: r.URL.RawQuery,
		Header:   r.Header,
	}
	mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	v.ContentType = strings.ToLower(strings.TrimSpace(mediaType))

	if maxBody <= 0 || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 ||
		r.Header.Get("Upgrade") != "" || !textual(v.ContentType) {
		return v
	}

	limit := int64(maxBody)
	if r.ContentLength > 0 && r.ContentLength < limit {
		limit = r.ContentLength
	}
	buf := bytes.NewBuffer(make([]byte, 0, limit))
	_, err := buf.ReadFrom(io.LimitReader(r.Body, limit))
	v.Body = buf.Bytes()

	rest := io.Reader(r.Body)
	if err != nil {
		// The client went away mid-body. The next reader must see the same
		// failure rather than a silently shortened body.
		rest = failingReader{err}
	}
	r.Body = replayedBody{Reader: io.MultiReader(bytes.NewReader(v.Body), rest), Closer: r.Body}
	return v
}

// Describe builds the view of a request that is known only by its request line,
// as reported to the check API. The target may include a query string.
func Describe(method, target, userAgent string) *View {
	target, _, _ = strings.Cut(target, "#")
	path, query, _ := strings.Cut(target, "?")
	return &View{
		Method:   method,
		Path:     unescape(path, false),
		RawPath:  path,
		RawQuery: query,
		Header:   http.Header{"User-Agent": {userAgent}},
	}
}

// replayedBody is a request body whose beginning has already been read once.
type replayedBody struct {
	io.Reader
	io.Closer
}

// failingReader reports a read error that already happened.
type failingReader struct{ err error }

// Read implements io.Reader.
func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// textual reports whether a media type is worth reading as text. A missing type
// counts: clients that leave it out are more often tools than browsers. Event
// and line-delimited streams do not, because buffering one would stall it.
func textual(mediaType string) bool {
	if strings.Contains(mediaType, "stream") || strings.Contains(mediaType, "ndjson") {
		return false
	}
	switch {
	case mediaType == "", strings.HasPrefix(mediaType, "text/"),
		strings.HasSuffix(mediaType, "json"), strings.HasSuffix(mediaType, "xml"),
		mediaType == "application/x-www-form-urlencoded", mediaType == "multipart/form-data",
		mediaType == "application/graphql", mediaType == "application/javascript":
		return true
	default:
		return false
	}
}

// eachPair calls fn for every decoded name and value of a query string or form
// body, stopping when fn returns false. Unlike url.ParseQuery it never rejects
// a malformed escape: a broken escape is how some payloads hide.
func eachPair(raw string, fn func(name, value string) bool) bool {
	for raw != "" {
		var pair string
		pair, raw, _ = strings.Cut(raw, "&")
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		if !fn(decode(name, true), decode(value, true)) {
			return false
		}
	}
	return true
}

// eachJSONString calls fn for every string in a JSON document, keys included,
// stopping when fn returns false. A document cut short by the capture limit
// yields the strings before the cut. It reports whether anything parsed.
func eachJSONString(body []byte, fn func(string) bool) (parsed bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		token, err := dec.Token()
		if err != nil {
			return parsed
		}
		parsed = true
		if s, ok := token.(string); ok && !fn(s) {
			return parsed
		}
	}
}

// decode percent-decodes a value, twice when the first pass uncovers another
// layer of escapes, which is the usual way to slip a payload past a filter.
func decode(s string, plusIsSpace bool) string {
	s = unescape(s, plusIsSpace)
	if strings.IndexByte(s, '%') >= 0 {
		s = unescape(s, false)
	}
	return s
}

// unescape decodes %XX sequences and leaves malformed ones as they are.
func unescape(s string, plusIsSpace bool) string {
	if strings.IndexByte(s, '%') < 0 && (!plusIsSpace || strings.IndexByte(s, '+') < 0) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+' && plusIsSpace:
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// isHex reports whether c is a hexadecimal digit.
func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// unhex returns the value of a hexadecimal digit.
func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
