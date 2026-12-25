package inspect

import (
	"regexp"
	"strings"

	"github.com/nshekhawat/portcullis/internal/signals"
)

// location is a bitmask of the places in a request a rule applies to.
type location uint8

// Locations.
const (
	inPath location = 1 << iota
	inQuery
	inBody
	inHeader

	inURL    = inPath | inQuery
	inValue  = inPath | inQuery | inBody
	anywhere = inValue | inHeader
)

// rule is one payload shape.
type rule struct {
	name   string
	threat signals.Threat
	where  location
	// needs lists marks of which at least one must be present. Zero needs none.
	needs mark
	// hints lists literals of which at least one must be present. They are
	// checked before the expression because a substring search is far cheaper.
	hints []string
	// spaced matches against the text before comments and whitespace are
	// flattened, for rules where a line break is part of the payload.
	spaced bool
	// evenInDocuments keeps the threat level inside prose and long text, for
	// shapes that have no innocent reading.
	evenInDocuments bool
	re              *regexp.Regexp
}

// match reports whether v has the rule's shape.
func (r *rule) match(v *value, at location) bool {
	if r.where&at == 0 || r.needs != 0 && r.needs&v.marks == 0 {
		return false
	}
	text := v.flat
	if r.spaced {
		text = v.text
	}
	if len(r.hints) > 0 && !containsAny(text, r.hints) {
		return false
	}
	return r.re.MatchString(text)
}

// binDir is the optional directory in front of an injected command.
const binDir = `(?:/(?:usr/)?(?:local/)?s?bin/)?`

// chained is what separates an injected command from the argument before it.
const chained = "(?:[;|&\n`]|\\$\\()\\s*" + binDir

// jsCall is script that proves execution or steals a session.
const jsCall = `(?:alert|prompt|confirm|print|eval|fetch|atob|import) ?[(\x60]|document ?[.\[]|window ?[.\[]|string\.fromcharcode|xmlhttprequest|\.src ?=`

// valueRules are matched against every decoded value, in order. Exploit rules
// come first so the first hit is the strongest.
//
// Text is lower-case. Expressions use RE2, so matching time is linear in the
// input whatever an attacker sends. Avoid large counted repetitions: each count
// is a matcher state, and states multiply the cost of every input byte.
var valueRules = []rule{
	// SQL injection.
	{
		name: "sqli_union", threat: signals.ThreatExploit, where: anywhere, needs: markSpace,
		hints: []string{"union"},
		re:    regexp.MustCompile(`\bunion(?: all| distinct)? ?\(? ?select\b ?(?:null\b|[\d'"@*(]|[\w.]+ ?[(,]|.+ from )`),
	},
	{
		name: "sqli_tautology", threat: signals.ThreatExploit, where: anywhere, needs: markQuote,
		hints: []string{"or", "and", "||", "&&"},
		re: regexp.MustCompile(`['"] ?\)* ?(?:or|and|\|\||&&) ?\(* ?` +
			`(?:not )?(?:\d+ ?(?:=|<|>|like) ?\d+|'[^']*' ?(?:=|like) ?'|"[^"]*" ?(?:=|like) ?"|true\b|\d+ ?(?:--|#|/\*))`),
	},
	{
		name: "sqli_tautology", threat: signals.ThreatExploit, where: anywhere, needs: markSpace,
		hints: []string{"="},
		re:    regexp.MustCompile(`^-?[\w.]{1,32}\)* (?:or|and) \(*\d{1,8} ?= ?\d{1,8}\)*(?: ?(?:--|#|/\*|order|limit|union|$))`),
	},
	{
		name: "sqli_time", threat: signals.ThreatExploit, where: anywhere, needs: markParen,
		hints: []string{"sleep", "benchmark", "receive_message"},
		re: regexp.MustCompile(`(?:\bor|\band|\bselect|\bfrom|\bby|\|\||[,'"(]|;) ?\(* ?(?:select ?\(? ?)?(?:pg_)?sleep ?\( ?\d+(?:\.\d+)? ?\)` +
			`(?: ?(?:--|#|\)|and\b|or\b|as\b|from\b|'|"|,|$))|\bbenchmark ?\( ?\d+ ?,|\bdbms_(?:pipe\.receive_message|lock\.sleep|session\.sleep) ?\(`),
	},
	{
		name: "sqli_time", threat: signals.ThreatExploit, where: anywhere, needs: markQuote,
		hints: []string{"waitfor"},
		re:    regexp.MustCompile(`\bwaitfor (?:delay|time) ?['"]\d`),
	},
	{
		name: "sqli_stacked", threat: signals.ThreatExploit, where: anywhere, needs: markChain,
		hints: []string{"drop", "delete", "insert", "update", "truncate", "alter", "create", "exec", "select", "shutdown"},
		re: regexp.MustCompile(`['")\d] ?\)* ?; ?(?:drop (?:table|database|user|view)|delete from|insert into|update \w+ set|truncate table` +
			`|alter (?:table|user|login)|create (?:table|user|function)|exec(?:ute)?[ (]+(?:master|xp_|sp_|')|select (?:pg_|\*|\w+\()|shutdown\b)`),
	},
	{
		name: "sqli_schema", threat: signals.ThreatExploit, where: anywhere, needs: markSpace | markParen,
		hints: []string{"information_schema", "sqlite_master", "pg_catalog", "pg_shadow", "mysql.user", "xp_cmdshell", "sysobjects", "all_tables"},
		re:    regexp.MustCompile(`\bfrom [\x60"\[]?(?:information_schema[\x60"\]]?\.|sqlite_master\b|pg_catalog\.|pg_shadow\b|mysql\.user\b|(?:\w+\.\.)?sysobjects\b|all_tables\b)|\bxp_cmdshell\b ?['"(]`),
	},
	{
		name: "sqli_function", threat: signals.ThreatExploit, where: anywhere, needs: markParen | markQuote,
		hints: []string{"extractvalue", "updatexml", "load_file", "outfile", "dumpfile", "group_concat", "utl_http", "xmltype"},
		re: regexp.MustCompile(`\b(?:extractvalue|updatexml) ?\( ?[^,]*, ?concat ?\(|\bload_file ?\( ?(?:['"]|0x|char)` +
			`|\binto (?:out|dump)file ['"]|\bselect\b.*\bgroup_concat ?\(|\butl_http\.request ?\(`),
	},
	{
		name: "sqli_comment_tail", threat: signals.ThreatExploit, where: inValue, needs: markQuote,
		hints: []string{"--", "#", "/*"},
		re:    regexp.MustCompile(`^[\w@.+-]{0,64}['"]\)* ?(?:--|#|/\*)[ +-]*$`),
	},

	// NoSQL injection: a credential can never be an operator.
	{
		name: "nosqli_credential", threat: signals.ThreatExploit, where: inQuery | inBody, needs: markDollar,
		re: regexp.MustCompile(`^(?:pass(?:word|wd)?|user(?:name)?|email|login|pin|otp|token)\[\$\w+\]|"(?:pass(?:word|wd)?|user(?:name)?|email|login|pin|otp|token)" ?: ?\{ ?"\$\w+"`),
	},

	// Cross-site scripting.
	{
		name: "xss_script", threat: signals.ThreatExploit, where: inURL, needs: markAngle,
		hints: []string{"<script", "< script"},
		re:    regexp.MustCompile(`< ?script\b[^>]*(?:>|src ?=)`),
	},
	{
		name: "xss_script", threat: signals.ThreatExploit, where: inBody, needs: markAngle,
		hints: []string{"<script", "< script"},
		re:    regexp.MustCompile(`< ?script\b[^>]*> ?.*?(?:` + jsCall + `)`),
	},
	{
		name: "xss_handler", threat: signals.ThreatExploit, where: inValue, needs: markAngle | markQuote,
		hints: []string{"on"},
		re:    regexp.MustCompile(`(?:<[a-z]+\b[^>]*[\s/"']|^[^<>]*["'][^<>]*\b)on[a-z]{3,24} ?= ?["'\x60]?[^>]*?(?:` + jsCall + `)`),
	},
	{
		name: "xss_uri", threat: signals.ThreatExploit, where: inValue, needs: markColon,
		hints: []string{"javascript", "data:text/html"},
		re:    regexp.MustCompile(`(?:^|["'= (])(?:java\s?script ?: ?(?:/[/*]|void|` + jsCall + `)|data:text/html[;,])`),
	},

	// Command and code injection.
	{
		name: "cmdi_read", threat: signals.ThreatExploit, where: anywhere, needs: markChain | markDollar, spaced: true,
		hints: []string{"etc", "proc", "..", ".env", "c:", "$", "~", ".ssh", "flag", "/var", "/root", "/home"},
		re:    regexp.MustCompile(chained + `(?:cat|head|tail|less|more|tac|nl|xxd|strings|base64|type|ls|find|grep|cp|mv)(?:\s+-[\w-]+)*(?:\s+|\$\{?ifs\}?(?:\$9)?|<)["']?(?:/(?:etc|proc|var|root|home|app|flag)\b|\.\./|~|c:\\|\$|\.env\b|\.ssh)`),
	},
	{
		name: "cmdi_identity", threat: signals.ThreatExploit, where: anywhere, needs: markChain | markDollar, spaced: true,
		hints: []string{"whoami", "uname", "ifconfig", "ipconfig", "netstat", "systeminfo", "$(id)", "`id`", "$(hostname)", "`hostname`"},
		re:    regexp.MustCompile("(?:" + chained + `(?:whoami|uname(?:\s+-[a-z]+)?|ifconfig|ipconfig(?:\s*/all)?|systeminfo|netstat\s+-\w+)|\$\((?:id|hostname)\)|` + "`(?:id|hostname)`" + `)\s*(?:$|[^\w.\s(])`),
	},
	{
		name: "cmdi_fetch", threat: signals.ThreatExploit, where: anywhere, needs: markChain | markDollar, spaced: true,
		hints: []string{"wget", "curl", "tftp", "certutil", "bitsadmin", "invoke-webrequest", "nslookup", "dig"},
		re: regexp.MustCompile(chained + `(?:(?:wget|curl|tftp|certutil(?:\.exe)?|bitsadmin|invoke-webrequest)(?:\s+-{1,2}[\w-]+(?:\s+[^\s;|&-][^\s;|&]*)??){0,6}\s+["']?` +
			`|(?:nslookup|dig)\s+)(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}|[\w-]+(?:\.[\w-]+)+|\$[({])`),
	},
	{
		name: "cmdi_shell", threat: signals.ThreatExploit, where: anywhere, needs: markChain | markDollar, spaced: true,
		hints: []string{"sh", "nc", "netcat", "python", "perl", "ruby", "php", "node", "cmd", "/dev/", "rm"},
		re: regexp.MustCompile(chained + `(?:(?:ba|z|da|k)?sh|python[23]?|perl|ruby|php|node|powershell(?:\.exe)?|pwsh)\s+(?:-(?:c|i|e|r|enc|nop|w|ep)\b)` +
			`|` + chained + `cmd(?:\.exe)?\s+/c\b|` + chained + `(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|/dev/(?:tcp|udp)/|` + chained + `rm\s+-[rf]{1,3}\s+[/~*.]`),
	},
	{
		name: "cmdi_time", threat: signals.ThreatExploit, where: anywhere, needs: markChain | markDollar, spaced: true,
		hints: []string{"sleep", "ping", "timeout"},
		re:    regexp.MustCompile(chained + `(?:sleep\s+\d{1,3}|ping\s+-[nc]\s*\d+\s+[\w.-]+|timeout\s+/t\s+\d+)\s*(?:$|[;|&)#"'\x60])`),
	},
	{
		name: "shellshock", threat: signals.ThreatExploit, where: anywhere, needs: markParen, evenInDocuments: true,
		hints: []string{"() {", "(){"},
		re:    regexp.MustCompile(`^\(\) ?\{ ?(?::|_|[^}]{0,8}\};|\})`),
	},
	{
		name: "code_php", threat: signals.ThreatExploit, where: anywhere, needs: markAngle,
		hints: []string{"<?"},
		re:    regexp.MustCompile(`<\?(?:php|=)?.*?(?:\b(?:system|shell_exec|passthru|popen|proc_open|assert|eval|exec|base64_decode)\b ?\(|\$_(?:get|post|request|cookie|server) ?\[)`),
	},
	{
		name: "code_runtime", threat: signals.ThreatExploit, where: anywhere, needs: markParen,
		hints: []string{"child_process", "__import__", "getruntime", "processbuilder", "mainmodule", "os.system", "os.popen", "objectinputstream"},
		re: regexp.MustCompile(`\brequire ?\( ?['"](?:node:)?child_process['"] ?\)|\bprocess\.mainmodule\b|\b__import__ ?\( ?['"](?:os|subprocess|builtins)['"] ?\)` +
			`|\bgetruntime ?\( ?\) ?\.exec\b|\bnew (?:java\.lang\.)?processbuilder ?\(|\bos\.(?:system|popen) ?\( ?['"]`),
	},

	// Template and expression injection.
	{
		name: "jndi_lookup", threat: signals.ThreatExploit, where: anywhere, needs: markDollar, evenInDocuments: true,
		hints: []string{"${"},
		re:    regexp.MustCompile(`\$\{ ?jndi ?:|\$\{(?:lower|upper|::?-|env:[^}]*:-|sys:[^}]*:-|date:)[^}]*\}.*(?:jndi|ldap|rmi|dns|:|\})`),
	},
	{
		name: "ssti_probe", threat: signals.ThreatExploit, where: anywhere, needs: markBrace | markAngle,
		re: regexp.MustCompile(`(?:\{\{|\$\{|#\{|\{%|<%=|\*\{|@\() ?['"]?\d{1,9}['"]? ?\* ?['"]?\d{1,9}['"]? ?(?:\}|%>|\))`),
	},
	{
		name: "ssti_escape", threat: signals.ThreatExploit, where: anywhere, needs: markBrace | markParen,
		hints: []string{"__", "java.lang", "freemarker", "memberaccess", "classloader", "@java", "lipsum", "cycler", "@ognl"},
		re: regexp.MustCompile(`__(?:class|globals|mro|subclasses|builtins|init)__.*(?:__|\[|\()|\bt\( ?java\.lang\.|freemarker\.template\.utility` +
			`|#_memberaccess|@java\.lang\.|@ognl\.|\{\{ ?(?:lipsum|cycler|joiner)\b`),
	},
	{
		name: "classloader", threat: signals.ThreatExploit, where: inQuery | inBody,
		hints: []string{"classloader"},
		re:    regexp.MustCompile(`\bclass\.(?:module\.)?classloader\b`),
	},

	// File access and server-side requests.
	{
		name: "traversal", threat: signals.ThreatExploit, where: anywhere, needs: markDots,
		re: regexp.MustCompile(`\.{2,}[/\\]+.*(?:etc[/\\]+(?:passwd|shadow|group|hosts|issue)|proc[/\\]+self|win(?:dows|nt)[/\\]|boot\.ini|\.ssh|id_rsa|\.env\b|\.git\b|\.aws|wp-config|web\.config|web-inf|config\.php)`),
	},
	{
		name: "traversal", threat: signals.ThreatExploit, where: inURL, needs: markDots,
		re: regexp.MustCompile(`(?:\.{2,}[/\\]+){3,}`),
	},
	{
		name: "lfi_target", threat: signals.ThreatExploit, where: inQuery | inBody, needs: markSlash,
		re: regexp.MustCompile(`^(?:file:/{0,3})?[/\\]*(?:etc/(?:passwd|shadow|group|hosts|sudoers|issue)|proc/self/(?:environ|cmdline|maps|fd)|root/\.|var/log/(?:apache|nginx|auth))|^(?:file:/{0,3})?c:[/\\]+(?:windows|boot\.ini)`),
	},
	{
		name: "lfi_wrapper", threat: signals.ThreatExploit, where: inValue, needs: markColon,
		hints: []string{"://"},
		re:    regexp.MustCompile(`^(?:php://(?:filter|input|fd)|phar://|expect://|zip://.+#|glob://|gopher://|dict://|netdoc://|jar:https?://)`),
	},
	{
		name: "null_byte", threat: signals.ThreatExploit, where: inURL, needs: markNull,
		re: regexp.MustCompile(`\x00`),
	},
	{
		name: "ssrf_metadata", threat: signals.ThreatExploit, where: inQuery | inBody, needs: markColon | markDigit | markSlash,
		hints: []string{"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254", "0xa9fea9fe", "2852039166", "169.254.170.2", "metadata.azure"},
		re:    regexp.MustCompile(`(?:^|//|[@\[])(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.\w+|100\.100\.100\.200|fd00:ec2::254|0xa9fea9fe|2852039166)(?:[:/\]?#]|$)`),
	},
	{
		name: "xxe", threat: signals.ThreatExploit, where: inQuery | inBody, needs: markAngle, evenInDocuments: true,
		hints: []string{"<!entity", "<!doctype"},
		re:    regexp.MustCompile(`<!entity (?:% ?)?[\w.-]+ (?:system|public) ?["']|<!doctype [\w:.-]+ system ["'](?:file|https?|ftp|php|expect):`),
	},

	// Everything below is suspicious, not conclusive.
	{
		name: "sql_keywords", threat: signals.ThreatSuspicious, where: inValue, needs: markSpace,
		hints: []string{"select ", "union ", "order by ", "having "},
		re:    regexp.MustCompile(`\bunion(?: all)? select\b|\bselect .+ from \w|^['"\d)]+ ?(?:order by|group by|having) \d`),
	},
	{
		name: "sql_probe", threat: signals.ThreatSuspicious, where: inURL, needs: markQuote,
		re: regexp.MustCompile(`^[\w-]{1,20}['"][)'"]*$|^['"][)('"]*$`),
	},
	{
		name: "nosql_operator", threat: signals.ThreatSuspicious, where: inQuery | inBody, needs: markDollar,
		re: regexp.MustCompile(`\[\$(?:ne|gt|gte|lt|regex|where|exists|in|nin)\]|^\$(?:ne|gt|where|regex|exists)$`),
	},
	{
		name: "html_active", threat: signals.ThreatSuspicious, where: inValue, needs: markAngle,
		re: regexp.MustCompile(`<(?:script|iframe|object|embed|svg)\b|<[a-z]+\b[^>]* on[a-z]{3,24} ?=`),
	},
	{
		name: "shell_chain", threat: signals.ThreatSuspicious, where: inURL, needs: markChain | markDollar, spaced: true,
		re: regexp.MustCompile(chained + `(?:id|ls|pwd|env|cat|hostname|ps|set|dir|echo|sleep|ping|curl|wget|nslookup)\b\s*(?:$|[;|&)\s\x60])`),
	},
	{
		name: "server_code", threat: signals.ThreatSuspicious, where: anywhere, needs: markAngle,
		re: regexp.MustCompile(`<\?php\b|<\?=|<%@ ?page|<%=? ?(?:eval|request)|<jsp:`),
	},
	{
		name: "path_climb", threat: signals.ThreatSuspicious, where: inURL, needs: markDots,
		re: regexp.MustCompile(`(?:^|[/\\])\.\.(?:[/\\]|$)`),
	},
	{
		name: "file_uri", threat: signals.ThreatSuspicious, where: inQuery | inBody, needs: markColon,
		re: regexp.MustCompile(`^file:/`),
	},
	{
		name: "graphql_introspection", threat: signals.ThreatSuspicious, where: inQuery | inBody, needs: markBrace,
		hints: []string{"__schema", "__type"},
		re:    regexp.MustCompile(`\b__(?:schema|type) ?[({]`),
	},
}

// containsAny reports whether s contains at least one of the literals.
func containsAny(s string, literals []string) bool {
	for _, literal := range literals {
		if strings.Contains(s, literal) {
			return true
		}
	}
	return false
}
