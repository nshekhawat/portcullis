// Package inspect recognizes exploit payloads, probes for sensitive files and
// attack tools in a single request.
//
// It runs on the request path, so it is deterministic, needs no I/O beyond
// buffering the start of a textual body, and costs microseconds. It answers one
// question: does this request carry an attack that needs no context to
// recognize? Anything that needs history is left to the detection plane.
package inspect

import (
	"bytes"
	"strings"

	"github.com/nshekhawat/portcullis/internal/signals"
)

// DefaultMaxBodyBytes is how much of a request body is inspected by default.
const DefaultMaxBodyBytes = 8 * 1024

// maxURLBytes is how much of a query string or a header is inspected. Common
// servers refuse longer request lines, so a longer one is worth noticing.
const maxURLBytes = 8 * 1024

// Options configures an Inspector.
type Options struct {
	// MaxBodyBytes caps how much of a body is inspected. Negative disables body
	// inspection; zero means DefaultMaxBodyBytes.
	MaxBodyBytes int
	// ExemptPaths are path prefixes that are never inspected, for endpoints
	// whose job is to accept code, markup or queries.
	ExemptPaths []string
}

// Finding is the strongest match in a request.
type Finding struct {
	Threat signals.Threat
	// Rule names what matched. It never contains any part of the request.
	Rule string
}

// Inspector matches requests against the built-in rules. It holds no mutable
// state and is safe for concurrent use.
type Inspector struct {
	opts Options
}

// New returns an Inspector.
func New(opts Options) *Inspector {
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Inspector{opts: opts}
}

// MaxBodyBytes returns the body limit to pass to Capture.
func (i *Inspector) MaxBodyBytes() int { return i.opts.MaxBodyBytes }

// Exempt reports whether a path is excluded from inspection.
func (i *Inspector) Exempt(path string) bool {
	for _, prefix := range i.opts.ExemptPaths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// Inspect returns the strongest finding in a request.
func (i *Inspector) Inspect(v *View) Finding {
	if i.Exempt(v.Path) {
		return Finding{}
	}

	var s search
	_ = s.tool(v) || s.path(v) || s.query(v) || s.headers(v) || s.body(v)
	return s.best
}

// search accumulates the best finding of one request. Its methods report
// whether the search is over, which is as soon as something is blockable.
type search struct {
	best Finding
}

// found records a match if it is stronger than what is already there.
func (s *search) found(threat signals.Threat, rule string) bool {
	if threat > s.best.Threat {
		s.best = Finding{Threat: threat, Rule: rule}
	}
	return s.best.Threat.Blockable()
}

// value matches one decoded value against the payload rules.
func (s *search) value(decoded string, at location) bool {
	if strings.HasPrefix(decoded, "eyJ") && unsignedToken(decoded) {
		return s.found(signals.ThreatExploit, "unsigned_token")
	}
	v, ok := newValue(decoded)
	if !ok {
		return false
	}
	for i := range valueRules {
		r := &valueRules[i]
		if !r.match(&v, at) {
			continue
		}
		threat := r.threat
		if threat == signals.ThreatExploit && v.document && !r.evenInDocuments {
			threat = signals.ThreatSuspicious
		}
		if s.found(threat, r.name) {
			return true
		}
	}
	return false
}

// tool looks for clients that announce an attack framework or scanner.
func (s *search) tool(v *View) bool {
	if v.Header == nil {
		return false
	}
	if len(v.Header["X-Artx-Key"]) > 0 {
		return s.found(signals.ThreatTool, "attack_agent")
	}
	agent := v.Header.Get("User-Agent")
	if agent == "" {
		return false
	}
	agent = strings.ToLower(agent)
	if containsAny(agent, agentMarkers) {
		return s.found(signals.ThreatTool, "attack_agent")
	}
	if containsAny(agent, attackTools) {
		return s.found(signals.ThreatTool, "attack_tool")
	}
	if containsAny(agent, scanTools) {
		return s.found(signals.ThreatSuspicious, "scan_tool")
	}
	return false
}

// agentMarkers are User-Agent fragments left by the ARTEX agentic attack
// framework and its helpers. The bare word is not enough: it is also a company
// name.
var agentMarkers = []string{
	"artex-readonly", "artex-pentest", "artex-audit", "artex-verify", "artex-spawn", "artex-enrich",
	"artex-auth-pentest", "artex-agent", "artex-judge", "artex-worker", "artexverify/",
	"mozilla/5.0 (artex)", "antifox-", "scopeweaver",
}

// attackTools exist only to attack an application.
var attackTools = []string{
	"sqlmap", "nikto", "dirbuster", "gobuster", "feroxbuster", "ffuf", "fuzz faster u fool", "wfuzz",
	"dirsearch", "wpscan", "nuclei", "commix", "xsstrike", "havij", "w3af", "arachni", "jaeles", "tplmap",
}

// scanTools are scanners that owners and researchers also run.
var scanTools = []string{
	"masscan", "zgrab", "nmap", "nessus", "openvas", "acunetix", "netsparker", "qualys", "whatweb",
	"httpx - open-source", "katana", "spa-api-recon", "norma/",
}

// path inspects the request path.
func (s *search) path(v *View) bool {
	raw := strings.ToLower(v.RawPath)
	if strings.IndexByte(raw, '%') >= 0 && containsAny(raw, encodedTraversal) {
		return s.found(signals.ThreatExploit, "encoded_traversal")
	}

	path := v.Path
	if strings.IndexByte(path, '%') >= 0 {
		path = unescape(path, false)
	}
	if threat, rule := classifyPath(strings.ToLower(path)); threat != signals.ThreatNone && s.found(threat, rule) {
		return true
	}
	return s.value(path, inPath)
}

// encodedTraversal are escapes no client produces for a legitimate path.
var encodedTraversal = []string{
	"..%2f", "..%5c", "%2e%2e/", "%2e%2e%2f", "%2e%2e%5c", ".%2e/", "%2e./", "%252e%252e", "%c0%ae", "%c0%af",
}

// secretSegments are path segments that hold credentials or source history. No
// public site serves them.
var secretSegments = map[string]bool{
	".env": true, ".git": true, ".svn": true, ".hg": true, ".aws": true, ".ssh": true, ".kube": true,
	".docker": true, ".netrc": true, ".pgpass": true, ".npmrc": true, ".pypirc": true,
	".htpasswd": true, ".htaccess": true, ".bash_history": true, ".zsh_history": true, ".mysql_history": true,
	".git-credentials": true, ".terraform": true, "terraform.tfstate": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "web-inf": true,
}

// probedSegments are admin panels, debug endpoints and leftovers that scanners
// request everywhere and that some applications really have.
var probedSegments = map[string]bool{
	"wp-admin": true, "wp-login.php": true, "wp-json": true, "xmlrpc.php": true, "phpmyadmin": true, "pma": true,
	"adminer.php": true, "phpinfo.php": true, "info.php": true, "server-status": true, "server-info": true,
	"actuator": true, "heapdump": true, "jolokia": true, "web.config": true, "trace.axd": true, "elmah.axd": true,
	"_catalog": true, "_cat": true, "_all_dbs": true, "api-docs": true, "swagger.json": true, "swagger-ui": true,
	"swagger-ui.html": true, "openapi.json": true, "graphiql": true, "solr": true, "cgi-bin": true, "luci": true,
	"boaform": true, "hnap1": true, "loginform.jsp": true, "jmx-console": true, "env.js": true, "config.js": true,
	"config.json": true, "config.php": true, "config.yml": true, ".ds_store": true, ".vscode": true, ".idea": true,
	"docker-compose.yml": true, "dockerfile": true, "composer.lock": true, "telescope": true, "_ignition": true,
	"debug": true, "console": true, "shell.php": true, "cmd.php": true, "c99.php": true, "r57.php": true,
}

// probedSuffixes are file types that are left behind rather than published.
var probedSuffixes = []string{
	".sql", ".bak", ".old", ".orig", ".swp", ".save", ".sql.gz", ".sqlite", ".db", ".dump", ".js.map",
	".tar.gz", ".tgz", ".rar", ".zip", ".pem", ".key", ".log", ".asp", ".aspx", ".jsp", ".cgi",
}

// probedPrefixes start the made-up names tools request to learn what a missing
// page looks like.
var probedPrefixes = []string{"zzz-nonexistent", "zz-notexist", "artx-nonexistent", "nonexistent-"}

// classifyPath reports what a lower-cased path was looking for, segment by
// segment so "/repo.git/info" is not mistaken for "/.git/info".
func classifyPath(path string) (threat signals.Threat, rule string) {
	for rest := path; rest != ""; {
		var segment string
		segment, rest, _ = strings.Cut(rest, "/")
		segment, _, _ = strings.Cut(segment, ";") // "/.env;.css" reaches /.env on some servers
		if segment == "" {
			continue
		}
		if secretSegments[segment] || strings.HasPrefix(segment, ".env.") || strings.Contains(segment, "wp-config") {
			return signals.ThreatExploit, "secret_file"
		}
		if threat != signals.ThreatNone {
			continue
		}
		if probedSegments[segment] || rest == "" && hasAnySuffix(segment, probedSuffixes) || hasAnyPrefix(segment, probedPrefixes) {
			threat, rule = signals.ThreatProbe, "probe_path"
		}
	}
	return threat, rule
}

// query inspects query parameters, names included.
func (s *search) query(v *View) bool {
	raw := v.RawQuery
	if len(raw) > maxURLBytes {
		raw = raw[:maxURLBytes]
		s.found(signals.ThreatSuspicious, "oversized_query")
	}
	return !eachPair(raw, func(name, value string) bool {
		return !s.value(name, inQuery) && !s.value(value, inQuery)
	})
}

// headers inspects the headers applications log, parse or trust.
func (s *search) headers(v *View) bool {
	for name, values := range v.Header {
		if strings.HasPrefix(name, "Sec-") || strings.HasPrefix(name, "Accept") || strings.HasPrefix(name, "If-") {
			continue
		}
		for _, header := range values {
			if at := strings.Index(header, "eyJ"); at >= 0 && unsignedToken(header[at:]) {
				return s.found(signals.ThreatExploit, "unsigned_token")
			}
			// Ordinary headers have none of these, so most cost one scan.
			if name == "Authorization" || !strings.ContainsAny(header, "'\"`$|<{") && !strings.Contains(header, "..") {
				continue
			}
			if s.value(header[:min(len(header), maxURLBytes)], inHeader) {
				return true
			}
		}
	}
	return false
}

// body inspects the captured part of the body according to its type.
func (s *search) body(v *View) bool {
	if len(v.Body) == 0 {
		return false
	}
	switch {
	case v.ContentType == "application/x-www-form-urlencoded":
		return !eachPair(string(v.Body), func(name, value string) bool {
			return !s.value(name, inBody) && !s.value(value, inBody)
		})

	case strings.HasSuffix(v.ContentType, "json"), v.ContentType == "" && looksLikeJSON(v.Body):
		if bytes.Contains(v.Body, []byte(`"$`)) && s.credentialOperator(v.Body) {
			return true
		}
		if eachJSONString(v.Body, func(str string) bool { return !s.value(str, inBody) }) {
			return s.best.Threat.Blockable()
		}

	case v.ContentType == "multipart/form-data":
		if scriptUpload(v.Body) {
			return s.found(signals.ThreatExploit, "script_upload")
		}
	}
	return s.value(string(v.Body), inBody)
}

// credentialOperator matches a JSON login whose username or password is a query
// operator. It looks at the raw document because the rule spans a key and the
// object under it.
func (s *search) credentialOperator(body []byte) bool {
	flat := flatten(strings.ToLower(string(body)))
	for i := range valueRules {
		if r := &valueRules[i]; r.name == "nosqli_credential" && r.re.MatchString(flat) {
			return s.found(r.threat, r.name)
		}
	}
	return false
}

// looksLikeJSON reports whether a body without a content type starts like a
// JSON document.
func looksLikeJSON(body []byte) bool {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// scriptSuffixes are file types a web server would execute.
var scriptSuffixes = []string{".php", ".phtml", ".php5", ".php7", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi"}

// scriptUpload reports whether a multipart body uploads a server-side script: a
// file named like one that also contains the opening tag of one.
func scriptUpload(body []byte) bool {
	lower := bytes.ToLower(body)
	if !bytes.Contains(lower, []byte("<?")) && !bytes.Contains(lower, []byte("<%")) {
		return false
	}
	for rest := lower; ; {
		_, after, found := bytes.Cut(rest, []byte("filename="))
		if !found {
			return false
		}
		line, _, _ := bytes.Cut(after, []byte("\n"))
		name := string(line)
		for _, suffix := range scriptSuffixes {
			// "x.php", but also "x.php.jpg" and "x.php;.jpg".
			if at := strings.Index(name, suffix); at >= 0 && !isWordByte(name, at+len(suffix)) {
				return true
			}
		}
		rest = after
	}
}

// isWordByte reports whether s has a letter or digit at index i.
func isWordByte(s string, i int) bool {
	return i < len(s) && ('a' <= s[i] && s[i] <= 'z' || '0' <= s[i] && s[i] <= '9')
}

// hasAnySuffix reports whether s ends with one of the suffixes.
func hasAnySuffix(s string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

// hasAnyPrefix reports whether s starts with one of the prefixes.
func hasAnyPrefix(s string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
