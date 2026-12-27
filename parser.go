/* Copyright 2016 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package gonids implements a basic parser of IDS rules.
//
// For now the parser is very basic and it only parses a subset of fields.
// We intentionally omit http_encode as it doesn't seem to be used in practice.
package gonids

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// hexRE matches on hexadecimal content like |41 41 41| for example. Like
// Suricata, spaces and commas are skipped between hex digits, so |4 1| and
// |41,42| are hex too. It is anchored so parseContent only tries a match at the
// current pipe instead of scanning the rest of the content.
var hexRE = regexp.MustCompile(`(?i)^(\|(?:[\s,]*[a-f0-9][\s,]*[a-f0-9])+[\s,]*\|)`)

// hexSepReplacer drops the separators hexRE allows between hex digits.
var hexSepReplacer = strings.NewReplacer(" ", "", ",", "")

// metaSplitRE matches string in metadata.
var metaSplitRE = regexp.MustCompile(`,\s*`)

var appLayerProtocols = []string{
	"bittorrent-dht",
	"dcerpc",
	"dhcp",
	"dnp3",
	"dns",
	"enip",
	"ftp",
	"ftp-data",
	"http",
	"http1",
	"http2",
	"icmp",
	"icmpv4",
	"icmpv6",
	"igmp",
	"ike",
	"ikev2",
	"imap",
	"ip",
	"ip4",
	"ip6",
	"ipv4",
	"ipv6",
	"irc",
	"jabber",
	"krb5",
	"ldap",
	"mdns",
	"modbus",
	"mqtt",
	"nfs",
	"ntp",
	"pgsql",
	"pkthdr",
	"pop3",
	"quic",
	"rdp",
	"rfb",
	"sctp",
	"sip",
	"smb",
	"smtp",
	"snmp",
	"ssh",
	"tcp",
	"tcp-pkt",
	"tcp-stream",
	"telnet",
	"tftp",
	"tls",
	"udp",
	"websocket",
}

// multiBuffers are the sticky buffers Suricata 7+ supports multiple buffer
// matching for: "dns.query; content:A; dns.query; content:B;" lets A and B
// match in different queries, unlike "dns.query; content:A; content:B;".
var multiBuffers = []string{
	"dns.additionals.rrname", "dns.answer.name", "dns.answers.rrname", "dns.authorities.rrname",
	"dns.queries.rrname", "dns.query", "dns_query", "dns.query.name",
	"email.received", "email.url",
	"file.data", "file_data", "file.magic", "file.name",
	"ftp.completion_code", "ftp.reply",
	"http.request_header", "http.response_header", "http2.header_name",
	"ike.vendor",
	"krb5.cname", "krb5_cname", "krb5.sname", "krb5_sname",
	"ldap.request.attribute_type", "ldap.responses.attribute_type", "ldap.responses.dn", "ldap.responses.message",
	"mdns.additionals.rrname", "mdns.answers.rrname", "mdns.authorities.rrname", "mdns.queries.rrname",
	"mqtt.subscribe.topic", "mqtt.unsubscribe.topic",
	"quic.cyu.hash", "quic.cyu.string",
	"sdp.attribute", "sdp.bandwidth", "sdp.media.connection_data", "sdp.media.encryption_key",
	"sdp.media.media", "sdp.media.media_info", "sdp.repeat_time", "sdp.time",
	"sip.content_length", "sip.content_type", "sip.from", "sip.to", "sip.user_agent", "sip.via",
	"smtp.rcpt_to",
	"tls.alpn", "tls.certs", "tls.subjectaltname",
}

// parseContent decodes rule content match. For now it only takes care of escaped and hex
// encoded content.
func parseContent(content string) ([]byte, error) {
	if containsUnescaped(content) {
		return nil, fmt.Errorf("invalid special characters escaping")
	}

	// Walk the content once so that escaped characters and hex blocks are
	// resolved in a single pass. An escaped pipe (\|) is literal data and must
	// not open a hex block: decoding hex before resolving escapes would turn
	// e.g. content:"\|41 41\|" into "AA" instead of the literal "|41 41|".
	var b []byte
	for i := 0; i < len(content); {
		switch content[i] {
		case '\\':
			// containsUnescaped guarantees a valid escapable byte follows, so
			// emit it literally without interpreting it further.
			if i+1 < len(content) {
				b = append(b, content[i+1])
			}
			i += 2
		case '|':
			// A hex block only starts at an unescaped pipe; anything that
			// doesn't match hexRE here is a literal pipe.
			if loc := hexRE.FindStringIndex(content[i:]); loc != nil {
				r, err := hex.DecodeString(hexSepReplacer.Replace(content[i+1 : i+loc[1]-1]))
				if err != nil {
					return nil, fmt.Errorf("invalid hex content %q: %v", content[i:i+loc[1]], err)
				}
				b = append(b, r...)
				i += loc[1]
			} else {
				b = append(b, content[i])
				i++
			}
		default:
			b = append(b, content[i])
			i++
		}
	}
	return b, nil
}

// parsePCRE parses the components of a PCRE. Returns PCRE struct.
func parsePCRE(s string) (*PCRE, error) {
	c := strings.Count(s, "/")
	if c < 2 {
		return nil, fmt.Errorf("all pcre patterns must contain at least 2 '/', found: %d", c)
	}

	l := strings.LastIndex(s, "/")
	if l < 0 {
		return nil, fmt.Errorf("couldn't find options in PCRE")
	}

	i := strings.Index(s, "/")
	if l < 0 {
		return nil, fmt.Errorf("couldn't find start of pattern")
	}

	return &PCRE{
		Pattern: []byte(s[i+1 : l]),
		Options: []byte(s[l+1:]),
	}, nil
}

// lenRangeRE matches the min/max forms Suricata accepts for its integer
// keywords, <min>-<max> and <min><><max>, which are equivalent there.
var lenRangeRE = regexp.MustCompile(`^(\d+)\s*(-|<>)\s*(\d+)$`)

// parseLenNum parses a number for a LenMatch. Suricata's integer keywords are
// unsigned, which strconv.Atoi on its own would not enforce (e.g. dsize:-5).
func parseLenNum(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, strconv.IntSize-1)
	if err != nil {
		return 0, fmt.Errorf("%v is not an unsigned integer", s)
	}
	return int(n), nil
}

// parseLenMatch parses a LenMatch (like urilen). negate is set for the
// not-equal form the lexer emits as its own item (e.g. dsize:!9).
func parseLenMatch(k lenMatchType, negate bool, s string) (*LenMatch, error) {
	m := new(LenMatch)
	m.Kind = k
	m.Negate = negate
	// Everything up to the first ',' is the comparison, the rest are options.
	v := strings.TrimSpace(strings.Split(s, ",")[0])
	switch {
	// Min/Max center operator.
	case lenRangeRE.MatchString(v):
		p := lenRangeRE.FindStringSubmatch(v)
		lo, err := parseLenNum(p[1])
		if err != nil {
			return nil, err
		}
		hi, err := parseLenNum(p[3])
		if err != nil {
			return nil, err
		}
		if hi <= lo {
			return nil, fmt.Errorf("range upper bound must be greater than lower bound: %v", v)
		}
		// Suricata's integer keyword ranges are exclusive (lo < val < hi),
		// so adjacent bounds like 4-5 cannot match any value.
		if hi-lo < 2 {
			return nil, fmt.Errorf("%s range must contain a value: %v", k, v)
		}
		m.Operator = p[2]
		m.Min, m.Max = lo, hi

	// Leading operator, single number. Suricata also accepts an explicit '='.
	case strings.HasPrefix(v, ">"), strings.HasPrefix(v, "<"), strings.HasPrefix(v, "="):
		if strings.HasPrefix(v, ">=") || strings.HasPrefix(v, "<=") {
			m.Operator = v[:2]
		} else {
			m.Operator = v[:1]
		}
		// Suricata negates equality and ranges only, not an inequality.
		if negate && m.Operator != "=" {
			return nil, fmt.Errorf("%v cannot be negated", m.Operator)
		}
		num, err := parseLenNum(strings.TrimSpace(v[len(m.Operator):]))
		if err != nil {
			return nil, err
		}
		m.Num = num

	// Simple case, no operators.
	default:
		num, err := parseLenNum(v)
		if err != nil {
			return nil, err
		}
		m.Num = num
	}

	// Parse options:
	if strings.Contains(s, ",") {
		opts := strings.Split(s, ",")[1:]
		for i, o := range opts {
			opts[i] = strings.TrimSpace(o)
		}
		m.Options = opts
	}
	return m, nil
}

func parseBase64Decode(k byteMatchType, s string) (*ByteMatch, error) {
	if k != b64Decode {
		return nil, fmt.Errorf("kind %v is not base64_decode", k)
	}
	b := new(ByteMatch)
	b.Kind = k

	// All options to base64_decode are optional, and specified by their keyword.
	for _, p := range strings.Split(s, ",") {
		v := strings.TrimSpace(p)
		switch {
		case strings.HasPrefix(v, "bytes"):
			b.NumBytes = strings.TrimSpace(strings.SplitAfter(v, "bytes")[1])
		case strings.HasPrefix(v, "offset"):
			val := strings.TrimSpace(strings.SplitAfter(v, "offset")[1])
			b.Offset = val
			if i, err := strconv.Atoi(val); err == nil {
				if i < 0 {
					return nil, fmt.Errorf("offset must be non-negative: %d", i)
				}
			}
		case strings.HasPrefix(v, "relative"):
			b.Options = []string{"relative"}
		}
	}
	return b, nil
}

// parseByteMatch parses a ByteMatch.
func parseByteMatch(k byteMatchType, s string) (*ByteMatch, error) {
	b := new(ByteMatch)
	b.Kind = k

	parts := strings.Split(s, ",")

	if k == bMath {
		for _, p := range parts {
			p = strings.TrimSpace(p)
			switch {
			case strings.HasPrefix(p, "bytes "):
				b.NumBytes = strings.TrimSpace(strings.TrimPrefix(p, "bytes "))
			case strings.HasPrefix(p, "offset "):
				b.Offset = strings.TrimSpace(strings.TrimPrefix(p, "offset "))
			case strings.HasPrefix(p, "oper "):
				b.Operator = strings.TrimSpace(strings.TrimPrefix(p, "oper "))
			case strings.HasPrefix(p, "rvalue "):
				b.Value = strings.TrimSpace(strings.TrimPrefix(p, "rvalue "))
			case strings.HasPrefix(p, "result "):
				b.Variable = strings.TrimSpace(strings.TrimPrefix(p, "result "))
			default:
				b.Options = append(b.Options, p)
			}
		}
		return b, nil
	}

	// Num bytes is required for all byteMatchType keywords.
	if len(parts) < 1 {
		return nil, fmt.Errorf("%s keyword has %d parts", s, len(parts))
	}

	b.NumBytes = strings.TrimSpace(parts[0])

	if len(parts) < b.Kind.minLen() {
		return nil, fmt.Errorf("invalid %s length: %d", b.Kind, len(parts))
	}

	if k == bExtract || k == bJump {
		// Parse offset.
		b.Offset = strings.TrimSpace(parts[1])
	}

	if k == bExtract {
		// Parse variable name.
		b.Variable = strings.TrimSpace(parts[2])
	}

	if k == bTest {
		// Parse operator.
		b.Operator = strings.TrimSpace(parts[1])
		// Parse value. Can use a variable.
		b.Value = strings.TrimSpace(parts[2])
		// Parse offset.
		b.Offset = strings.TrimSpace(parts[3])
	}

	// The rest of the options, for all types not b64decode
	for i, l := b.Kind.minLen(), len(parts); i < l; i++ {
		parts[i] = strings.TrimSpace(parts[i])
		b.Options = append(b.Options, parts[i])
	}

	return b, nil
}

// parseFlowbit parses a flowbit.
func parseFlowbit(s string) (*Flowbit, error) {
	parts := strings.Split(s, ",")
	if len(parts) < 1 {
		return nil, fmt.Errorf("couldn't parse flowbit string: %s", s)
	}
	// Ensure all actions are of valid type.
	a := strings.ToLower(strings.TrimSpace(parts[0]))
	if !inSlice(a, []string{"noalert", "isset", "isnotset", "set", "unset", "toggle", "reset"}) {
		return nil, fmt.Errorf("invalid action for flowbit: %s", a)
	}
	fb := &Flowbit{
		Action: a,
	}
	switch fb.Action {
	case "noalert", "reset":
		if len(parts) > 1 && strings.TrimSpace(parts[1]) != "" {
			return nil, fmt.Errorf("%s shouldn't have a value", fb.Action)
		}
	default:
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("%s requires a value", fb.Action)
		}
		if len(parts) > 2 {
			return nil, fmt.Errorf("wrong number of parts for flowbit: %s", s)
		}
		fb.Value = strings.TrimSpace(parts[1])
	}
	return fb, nil
}

// parseXbit parses an xbit.
func parseXbit(s string) (*Xbit, error) {
	parts := strings.Split(s, ",")
	// All xbits must have an action, name and track
	if len(parts) < 3 {
		return nil, fmt.Errorf("not enough parts for xbits: %s", s)
	}
	// Ensure all actions are of valid type.
	a := strings.ToLower(strings.TrimSpace(parts[0]))
	if !inSlice(a, []string{"set", "unset", "isset", "isnotset", "toggle"}) {
		return nil, fmt.Errorf("invalid action for xbits: %s", a)
	}
	xb := &Xbit{
		Action: a,
		Name:   strings.TrimSpace(parts[1]),
	}

	// Track.
	t := strings.Fields(parts[2])
	if len(t) != 2 {
		return nil, fmt.Errorf("wrong number of parts for track: %v", t)
	}
	if strings.ToLower(t[0]) != "track" {
		return nil, fmt.Errorf("%s should be 'track'", t[0])
	}
	xb.Track = t[1]

	// Expire
	if len(parts) == 4 {
		e := strings.Fields(parts[3])
		if len(e) != 2 {
			return nil, fmt.Errorf("wrong number of parts for expire: %v", e)
		}
		if strings.ToLower(e[0]) != "expire" {
			return nil, fmt.Errorf("%s should be 'expire'", e[0])
		}
		xb.Expire = e[1]
	}
	return xb, nil

}

// parseFlowint parses a flowint.
func parseFlowint(s string) (*Flowint, error) {
	parts := strings.Split(s, ",")
	// All flowints must have a name and modifier
	if len(parts) < 2 {
		return nil, fmt.Errorf("not enough parts for flowint: %s", s)
	}
	// Ensure all actions are of valid type.
	m := strings.ToLower(strings.TrimSpace(parts[1]))
	if !inSlice(m, []string{"+", "-", "=", ">", "<", ">=", "<=", "==", "!=", "isset", "isnotset"}) {
		return nil, fmt.Errorf("invalid modifier for flowint: %s", m)
	}
	fi := &Flowint{
		Name:     strings.TrimSpace(parts[0]),
		Modifier: m,
	}

	if len(parts) == 3 {
		fi.Value = strings.TrimSpace(parts[2])
	}

	return fi, nil
}

// parseHostbit parses a hostbit (hostbits:<action>,<name>[,<direction>]).
func parseHostbit(s string) (*Hostbit, error) {
	parts := strings.Split(s, ",")
	// Ensure all actions are of valid type.
	a := strings.ToLower(strings.TrimSpace(parts[0]))
	if !inSlice(a, []string{"noalert", "set", "unset", "toggle", "isset", "isnotset"}) {
		return nil, fmt.Errorf("invalid action for hostbits: %s", a)
	}
	hb := &Hostbit{
		Action: a,
	}
	if hb.Action == "noalert" {
		if len(parts) > 1 {
			return nil, fmt.Errorf("noalert shouldn't have a name: %s", s)
		}
		return hb, nil
	}
	if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("%s requires a name", hb.Action)
	}
	if len(parts) > 3 {
		return nil, fmt.Errorf("wrong number of parts for hostbits: %s", s)
	}
	hb.Name = strings.TrimSpace(parts[1])
	if len(parts) == 3 {
		d := strings.ToLower(strings.TrimSpace(parts[2]))
		if !inSlice(d, []string{"src", "dst", "both"}) {
			return nil, fmt.Errorf("invalid direction for hostbits: %s", d)
		}
		hb.Direction = d
	}
	return hb, nil
}

// parseIPRep parses an iprep option (iprep:<side>,<category>,<operator>,<score>
// or iprep:<side>,<category>,<isset|isnotset>).
func parseIPRep(s string) (*IPRep, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 3 && len(parts) != 4 {
		return nil, fmt.Errorf("wrong number of parts for iprep: %s", s)
	}
	side := strings.ToLower(strings.TrimSpace(parts[0]))
	if !inSlice(side, []string{"any", "src", "dst", "both"}) {
		return nil, fmt.Errorf("invalid side for iprep: %s", side)
	}
	ir := &IPRep{
		Side:     side,
		Category: strings.TrimSpace(parts[1]),
	}
	if ir.Category == "" {
		return nil, fmt.Errorf("iprep requires a category: %s", s)
	}
	op := strings.ToLower(strings.TrimSpace(parts[2]))
	if len(parts) == 3 {
		if !inSlice(op, []string{"isset", "isnotset"}) {
			return nil, fmt.Errorf("invalid mode for iprep: %s", op)
		}
		ir.Operator = op
		return ir, nil
	}
	if !inSlice(op, []string{">=", "<=", ">", "<", "!=", "!", "="}) {
		return nil, fmt.Errorf("invalid operator for iprep: %s", op)
	}
	ir.Operator = op
	score := strings.TrimSpace(parts[3])
	if _, err := strconv.ParseUint(score, 10, 8); err != nil {
		return nil, fmt.Errorf("invalid score for iprep: %s", score)
	}
	ir.Score = score
	return ir, nil
}

// filestoreDirections and filestoreScopes are the optional arguments of the
// filestore keyword, in the order Suricata reads them.
var (
	filestoreDirections = []string{"request", "to_server", "response", "to_client", "both"}
	filestoreScopes     = []string{"file", "tx", "ssn", "flow"}
)

// parseFilestore parses the optional <direction>,<scope> arguments of a
// filestore option. They decide which files Suricata writes to disk, so
// dropping them changes what the rule stores.
func parseFilestore(s string) (*Filestore, error) {
	parts := strings.Split(s, ",")
	if len(parts) > 2 {
		return nil, fmt.Errorf("wrong number of parts for filestore: %s", s)
	}
	f := &Filestore{Direction: strings.ToLower(strings.TrimSpace(parts[0]))}
	if !inSlice(f.Direction, filestoreDirections) {
		return nil, fmt.Errorf("invalid direction for filestore: %s", f.Direction)
	}
	if len(parts) == 1 {
		return f, nil
	}
	f.Scope = strings.ToLower(strings.TrimSpace(parts[1]))
	if !inSlice(f.Scope, filestoreScopes) {
		return nil, fmt.Errorf("invalid scope for filestore: %s", f.Scope)
	}
	return f, nil
}

// parseStreamSize parses a stream_size option (stream_size:<direction>,<operator>,<number>).
func parseStreamSize(s string) (*StreamCmp, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid number of parts for stream_size: %d", len(parts))
	}
	dir := strings.TrimSpace(parts[0])
	if !inSlice(dir, []string{"server", "client", "both", "either"}) {
		return nil, fmt.Errorf("invalid direction for stream_size: %s", dir)
	}
	op := strings.TrimSpace(parts[1])
	if !inSlice(op, []string{">=", "<=", ">", "<", "!=", "!", "="}) {
		return nil, fmt.Errorf("invalid operator for stream_size: %s", op)
	}
	numStr := strings.TrimSpace(parts[2])
	num, err := strconv.ParseUint(numStr, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid number for stream_size: %s", numStr)
	}
	return &StreamCmp{
		Direction: dir,
		Operator:  op,
		Number:    uint32(num),
	}, nil
}

// parseDataset parses a dataset option.
func parseDataset(s string) (*Dataset, error) {
	parts := strings.Split(s, ",")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not enough parts for dataset: %s", s)
	}
	cmd := strings.ToLower(strings.TrimSpace(parts[0]))
	if !inSlice(cmd, []string{"isset", "isnotset", "set", "unset"}) {
		return nil, fmt.Errorf("invalid command for dataset: %s", cmd)
	}
	name := strings.TrimSpace(parts[1])
	if name == "" {
		return nil, fmt.Errorf("dataset requires a name: %s", s)
	}
	ds := &Dataset{
		Cmd:  cmd,
		Name: name,
	}
	for _, opt := range parts[2:] {
		opt = strings.TrimSpace(opt)
		if opt == "" {
			return nil, fmt.Errorf("empty option in dataset: %s", s)
		}
		ds.Options = append(ds.Options, opt)
	}
	return ds, nil
}

// parseDataRep parses a datarep option.
func parseDataRep(s string) (*DataRep, error) {
	parts := strings.Split(s, ",")
	if len(parts) < 3 {
		return nil, fmt.Errorf("not enough parts for datarep: %s", s)
	}
	name := strings.TrimSpace(parts[0])
	if name == "" {
		return nil, fmt.Errorf("datarep requires a name: %s", s)
	}
	op := strings.TrimSpace(parts[1])
	if !inSlice(op, []string{">", "<", ">=", "<=", "==", "!="}) {
		return nil, fmt.Errorf("invalid operator for datarep: %s", op)
	}
	val, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil {
		return nil, fmt.Errorf("invalid value for datarep: %v", err)
	}
	dr := &DataRep{
		Name:     name,
		Operator: op,
		Value:    val,
	}
	for _, opt := range parts[3:] {
		opt = strings.TrimSpace(opt)
		if opt == "" {
			return nil, fmt.Errorf("empty option in datarep: %s", s)
		}
		dr.Options = append(dr.Options, opt)
	}
	return dr, nil
}

// entropyFloat matches the numbers accepted for an entropy value (e.g. 7, 4.037, .5, 1e-2).
const entropyFloat = `[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?`

// entropyRangeRE matches an entropy range value (e.g. 4-6, 4<>6, !4-6).
var entropyRangeRE = regexp.MustCompile(`^(!?)(` + entropyFloat + `)\s*(?:-|<>)\s*(` + entropyFloat + `)$`)

// entropyCmpRE matches an entropy value with an optional comparison operator (e.g. 7, = 7, <=4.037).
var entropyCmpRE = regexp.MustCompile(`^(>=|<=|!=|=|>|<)?\s*(` + entropyFloat + `)$`)

// parseEntropy parses an entropy option: [bytes <int>], [offset <int>], value <entropy-spec>.
// Options are comma separated, may appear in any order, and value is required.
func parseEntropy(s string) (*Entropy, error) {
	e := new(Entropy)
	seen := make(map[string]bool)
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("empty option in entropy: %s", s)
		}
		name, val := p, ""
		if i := strings.IndexAny(p, " \t"); i >= 0 {
			name, val = p[:i], strings.TrimSpace(p[i:])
		}
		if seen[name] {
			return nil, fmt.Errorf("entropy %s already set: %s", name, s)
		}
		seen[name] = true
		switch name {
		case "bytes":
			n, err := strconv.ParseInt(val, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid entropy bytes: %q", val)
			}
			e.Bytes = int(n)
		case "offset":
			n, err := strconv.Atoi(val)
			if err != nil || n < -65535 || n > 65535 {
				return nil, fmt.Errorf("invalid entropy offset, must be between -65535 and 65535: %q", val)
			}
			e.Offset = n
		case "value":
			if err := parseEntropyValue(e, val); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unknown entropy option: %q", p)
		}
	}
	if !seen["value"] {
		return nil, fmt.Errorf("entropy requires a value: %s", s)
	}
	return e, nil
}

// parseEntropyValue parses the <entropy-spec> of an entropy value option into e.
func parseEntropyValue(e *Entropy, s string) error {
	if m := entropyRangeRE.FindStringSubmatch(s); m != nil {
		lo, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			return fmt.Errorf("invalid entropy value: %q", s)
		}
		hi, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			return fmt.Errorf("invalid entropy value: %q", s)
		}
		if hi <= lo {
			return fmt.Errorf("entropy range upper bound must be greater than lower bound: %q", s)
		}
		e.Operator = "<>"
		if m[1] == "!" {
			e.Operator = "!<>"
		}
		e.Min, e.Max = lo, hi
		return nil
	}
	m := entropyCmpRE.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("invalid entropy value: %q", s)
	}
	v, err := strconv.ParseFloat(m[2], 64)
	if err != nil {
		return fmt.Errorf("invalid entropy value: %q", s)
	}
	e.Operator = m[1]
	e.Value = v
	return nil
}

// parseThreshold parses a threshold option.
func parseThreshold(s string) (*Threshold, error) {
	t := &Threshold{}
	for _, p := range strings.Split(s, ",") {
		kv := strings.Fields(strings.TrimSpace(p))
		if len(kv) < 2 {
			return nil, fmt.Errorf("invalid threshold key-value pair: %q", p)
		}
		key := strings.ToLower(kv[0])
		val := kv[1]
		switch key {
		case "type":
			switch strings.ToLower(val) {
			case "limit", "threshold", "both", "backoff":
				t.Type = strings.ToLower(val)
			default:
				return nil, fmt.Errorf("invalid threshold type: %s", val)
			}
		case "track":
			switch strings.ToLower(val) {
			case "by_src", "by_dst", "by_both", "by_flow", "by_rule":
				t.Track = strings.ToLower(val)
			default:
				return nil, fmt.Errorf("invalid threshold track: %s", val)
			}
		case "count":
			c, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid threshold count: %v", err)
			}
			if c <= 0 {
				return nil, fmt.Errorf("threshold count must be positive, non-zero: %d", c)
			}
			t.Count = c
		case "seconds":
			sec, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid threshold seconds: %v", err)
			}
			if sec <= 0 {
				return nil, fmt.Errorf("threshold seconds must be positive, non-zero: %d", sec)
			}
			t.Seconds = sec
		case "multiplier":
			m, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid threshold multiplier: %v", err)
			}
			if m <= 0 {
				return nil, fmt.Errorf("threshold multiplier must be positive, non-zero: %d", m)
			}
			t.Multiplier = m
		default:
			return nil, fmt.Errorf("unknown threshold parameter: %s", key)
		}
	}

	if t.Type == "" {
		return nil, fmt.Errorf("threshold requires a type")
	}
	if t.Track == "" {
		return nil, fmt.Errorf("threshold requires a track option")
	}
	if t.Count == 0 {
		return nil, fmt.Errorf("threshold requires a count option")
	}

	if t.Type == "backoff" {
		if t.Track != "by_flow" {
			return nil, fmt.Errorf("type backoff can only be used with track by_flow, got: %s", t.Track)
		}
		if t.Multiplier == 0 {
			return nil, fmt.Errorf("type backoff requires a multiplier")
		}
		if t.Seconds > 0 {
			return nil, fmt.Errorf("seconds cannot be used with type backoff")
		}
	} else {
		if t.Multiplier > 0 {
			return nil, fmt.Errorf("multiplier can only be used with type backoff")
		}
	}

	return t, nil
}

// parseDetectionFilter parses a detection_filter option.
func parseDetectionFilter(s string) (*DetectionFilter, error) {
	d := &DetectionFilter{}
	for _, p := range strings.Split(s, ",") {
		kv := strings.Fields(strings.TrimSpace(p))
		if len(kv) < 2 {
			return nil, fmt.Errorf("invalid detection_filter key-value pair: %q", p)
		}
		key := strings.ToLower(kv[0])
		val := kv[1]
		switch key {
		case "track":
			switch strings.ToLower(val) {
			case "by_src", "by_dst", "by_both", "by_flow", "by_rule":
				d.Track = strings.ToLower(val)
			default:
				return nil, fmt.Errorf("invalid detection_filter track: %s", val)
			}
		case "count":
			c, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid detection_filter count: %v", err)
			}
			if c <= 0 {
				return nil, fmt.Errorf("detection_filter count must be positive, non-zero: %d", c)
			}
			d.Count = c
		case "seconds":
			sec, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid detection_filter seconds: %v", err)
			}
			if sec <= 0 {
				return nil, fmt.Errorf("detection_filter seconds must be positive, non-zero: %d", sec)
			}
			d.Seconds = sec
		case "unique_on":
			switch strings.ToLower(val) {
			case "src_port", "dst_port":
				d.UniqueOn = strings.ToLower(val)
			default:
				return nil, fmt.Errorf("invalid detection_filter unique_on: %s", val)
			}
		default:
			return nil, fmt.Errorf("unknown detection_filter parameter: %s", key)
		}
	}

	if d.Track == "" {
		return nil, fmt.Errorf("detection_filter requires a track option")
	}
	if d.Count == 0 {
		return nil, fmt.Errorf("detection_filter requires a count option")
	}
	if d.Seconds == 0 {
		return nil, fmt.Errorf("detection_filter requires a seconds option")
	}

	return d, nil
}

var versionOperators = []string{">=", "<=", "!=", "==", "=", ">", "<"}

func validVersionString(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return false
		}
	}
	return true
}

func parseVersionConstraints(s string) ([][]VersionConstraint, error) {
	orParts := strings.Split(s, "|")
	var result [][]VersionConstraint
	for _, orPart := range orParts {
		rem := strings.TrimSpace(orPart)
		if rem == "" {
			return nil, fmt.Errorf("empty version constraint in %q", s)
		}
		var andGroup []VersionConstraint
		for rem != "" {
			var op string
			for _, candidate := range versionOperators {
				if strings.HasPrefix(rem, candidate) {
					op = candidate
					rem = strings.TrimSpace(rem[len(candidate):])
					break
				}
			}
			if op == "" {
				return nil, fmt.Errorf("invalid version operator in %q", s)
			}
			fields := strings.Fields(rem)
			if len(fields) == 0 {
				return nil, fmt.Errorf("missing version number after %q in %q", op, s)
			}
			ver := fields[0]
			if !validVersionString(ver) {
				return nil, fmt.Errorf("invalid version %q in %q", ver, s)
			}
			andGroup = append(andGroup, VersionConstraint{
				Operator: op,
				Version:  ver,
			})
			rem = strings.TrimSpace(rem[len(ver):])
		}
		result = append(result, andGroup)
	}
	return result, nil
}

// parseRequires parses a requires option.
func parseRequires(req *Requires, s string) (*Requires, error) {
	if req == nil {
		req = &Requires{}
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, " ", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid requires parameter: %q", part)
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])
		if val == "" {
			return nil, fmt.Errorf("empty value for requires %s", key)
		}
		switch key {
		case "version":
			if len(req.Version) > 0 {
				return nil, fmt.Errorf("requires version specified multiple times")
			}
			vc, err := parseVersionConstraints(val)
			if err != nil {
				return nil, err
			}
			req.Version = vc
		case "feature":
			if len(strings.Fields(val)) != 1 {
				return nil, fmt.Errorf("invalid requires feature %q", val)
			}
			req.Features = append(req.Features, val)
		case "keyword":
			if len(strings.Fields(val)) != 1 {
				return nil, fmt.Errorf("invalid requires keyword %q", val)
			}
			req.Keywords = append(req.Keywords, val)
		default:
			return nil, fmt.Errorf("unknown requires key: %s", key)
		}
	}
	return req, nil
}

// containsUnescaped checks content whether special characters are properly escaped.
func containsUnescaped(s string) bool {
	esc := false

	for _, b := range s {
		if esc {
			switch b {
			case '\\', ';', '"', ':', '|', '[', ']', '+', '.', ' ':
				esc = false
			default:
				return true
			}
		} else {
			switch b {
			case '\\':
				esc = true
			case ';', '"':
				return true
			}
		}
	}

	return esc
}

func unquote(s string) string {
	if strings.IndexByte(s, '"') < 0 {
		return s
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

// unescapeMsg resolves the escaped backslashes, quotes, and semicolons of a
// msg value, like Suricata does, so Description holds the message text itself.
func unescapeMsg(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"' || s[i+1] == ';') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// escapeMsg escapes the backslashes, quotes, and semicolons of a Description
// so they cannot end the msg string or the option when the rule is parsed again.
func escapeMsg(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `;`, `\;`).Replace(s)
}

func inSlice(str string, strings []string) bool {
	for _, k := range strings {
		if str == k {
			return true
		}
	}
	return false
}

// comment decodes a comment (commented rule, or just a comment.)
func (r *Rule) comment(key item) error {
	if key.typ != itemComment {
		panic("item is not a comment")
	}
	if r.Disabled {
		// ignoring comment for rule with empty action
		return nil
	}
	rule, err := parseRuleAux(key.value, true)

	// If there was an error this means the comment is not a rule.
	if err != nil {
		return fmt.Errorf("this is not a rule: %s", err)
	}

	// We parsed a rule, this was a comment so set the rule to disabled.
	rule.Disabled = true

	// Overwrite the rule we're working on with the recently parsed, disabled rule.
	*r = *rule
	return nil
}

// action decodes an IDS rule option based on its key.
func (r *Rule) action(key item) error {
	if key.typ != itemAction {
		panic("item is not an action")
	}
	if !inSlice(key.value, []string{"alert", "drop", "pass", "reject", "rejectsrc", "rejectdst", "rejectboth", "config"}) {
		return fmt.Errorf("invalid action: %v", key.value)
	}
	r.Action = key.value
	return nil
}

// protocol decodes an IDS rule protocol based on its key.
func (r *Rule) protocol(key item) error {
	if key.typ != itemProtocol {
		panic("item is not a protocol")
	}
	if !inSlice(key.value, appLayerProtocols) {
		return fmt.Errorf("invalid protocol: %v", key.value)
	}
	r.Protocol = key.value
	return nil
}

// network decodes an IDS rule network (networks and ports) based on its key.
func (r *Rule) network(key item) error {
	val := strings.ReplaceAll(key.value, " ", "")
	// Identify if the whole network component is negated. Like Suricata, a
	// leading ! in front of a list such as !1.1.1.1,2.2.2.2 or
	// ![1.1.1.1],[2.2.2.2] negates only the first entry, so only take it as
	// negating the whole set when no top level comma follows the !.
	negated := false
	if tmp := strings.TrimPrefix(val, "!"); len(tmp) < len(val) && !strings.HasPrefix(tmp, "!") {
		if parts, ok := splitTopLevel(tmp); ok && len(parts) == 1 {
			negated = true
			val = tmp
		}
	}
	// Unwrap the list, but only when the leading [ is the one the final ]
	// closes: a list of groups such as [1.1.1.1],[2.2.2.2] is not one group and
	// would lose a bracket at each end.
	if isWrappedGroup(val) {
		val = val[1 : len(val)-1]
	}
	items, ok := splitTopLevel(val)
	if !ok {
		return fmt.Errorf("network component has unbalanced brackets: %v", val)
	}

	// Validate that no items contain spaces.
	for _, i := range items {
		if len(strings.Fields(i)) > 1 || len(strings.TrimSpace(i)) != len(i) {
			return fmt.Errorf("network component contains spaces: %v", i)
		}
	}
	switch key.typ {
	case itemSourceAddress:
		r.Source.NegateNets = negated
		if validNetworks(items) {
			r.Source.Nets = append(r.Source.Nets, items...)
		} else {
			return fmt.Errorf("some or all source ips are invalid: %v", items)
		}
	case itemSourcePort:
		r.Source.NegatePorts = negated
		if portsValid(items) {
			r.Source.Ports = append(r.Source.Ports, items...)
		} else {
			return fmt.Errorf("some or all source ports are invalid: %v", items)
		}
	case itemDestinationAddress:
		r.Destination.NegateNets = negated
		if validNetworks(items) {
			r.Destination.Nets = append(r.Destination.Nets, items...)
		} else {
			return fmt.Errorf("some or all destination ips are invalid: %v", items)
		}
	case itemDestinationPort:
		r.Destination.NegatePorts = negated
		if portsValid(items) {
			r.Destination.Ports = append(r.Destination.Ports, items...)
		} else {
			return fmt.Errorf("some or all destination ports are invalid: %v", items)
		}
	default:
		panic("item is not a network component")
	}
	return nil
}

// maxGroupDepth caps how deeply address and port groups may nest, matching the
// limit Suricata enforces in DetectAddressParseInternal and DetectPortParseDo.
const maxGroupDepth = 64

// splitTopLevel splits an address or port list on the commas that are not
// inside a nested [...] group. Suricata's DetectAddressParse2 and
// DetectPortParseDo only break a list on the commas they see at depth zero, so
// a nested group can sit at any position in the list. It reports false when the
// brackets are unbalanced, which also catches a reversed pair such as
// `$HOME_NET],[GARBAGE` that holds equal counts of [ and ].
func splitTopLevel(s string) ([]string, bool) {
	var items []string
	var depth, start int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth < 0 {
				return nil, false
			}
		case ',':
			if depth == 0 {
				items = append(items, s[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	return append(items, s[start:]), true
}

// isWrappedGroup reports whether s is a single [...] group, that is whether its
// leading [ is the one its final ] closes. A list of groups such as
// [1.1.1.1],[2.2.2.2] is not, so stripping its outer brackets would leave both
// halves unbalanced.
func isWrappedGroup(s string) bool {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i == len(s)-1
			}
		}
	}
	return false
}

// validGroupItems validates every entry of an address or port list with
// validAtom. An entry holding top level commas is validated entry by entry, and
// an entry that is itself a [...] group is unwrapped and validated the same way,
// so a group may sit at any position and nest up to maxGroupDepth.
func validGroupItems(items []string, depth int, validAtom func(string) bool) bool {
	if depth > maxGroupDepth {
		return false
	}
	for _, item := range items {
		// Split before trimming the negation, so that a doubly negated entry
		// such as !!1.1.1.1 keeps its second ! and fails validAtom.
		group, ok := splitTopLevel(item)
		if !ok {
			return false
		}
		if len(group) > 1 {
			if !validGroupItems(group, depth+1, validAtom) {
				return false
			}
			continue
		}
		item = strings.TrimPrefix(item, "!")
		// An empty entry, as in [], [80,,443] or a bare !, is not a list member.
		if item == "" {
			return false
		}
		if isWrappedGroup(item) {
			inner, ok := splitTopLevel(item[1 : len(item)-1])
			if !ok {
				return false
			}
			if !validGroupItems(inner, depth+1, validAtom) {
				return false
			}
			continue
		}
		if !validAtom(item) {
			return false
		}
	}
	return true
}

// validVarName reports whether s is a syntactically valid Suricata variable
// reference (e.g. $HOME_NET or $HTTP_PORTS).
func validVarName(s string) bool {
	return len(s) > 1 && s[0] == '$' && !strings.ContainsAny(s[1:], "$[]!:,")
}

// Validate that every item is between 0 and 65535.
func portsValid(p []string) bool {
	return validGroupItems(p, 0, validPortAtom)
}

// validPortAtom validates a single port, port range, "any", or port variable.
// The caller has already trimmed the single leading '!' an entry may carry, so
// any '!' left here (double negation or a negated range bound such as 80:!90)
// fails validation.
func validPortAtom(p string) bool {
	if p == "any" || validVarName(p) {
		return true
	}
	if loStr, hiStr, ok := strings.Cut(p, ":"); ok {
		if loStr == "" && hiStr == "" {
			return false
		}
		var lo uint64
		var hi uint64 = 65535
		var err error
		if loStr != "" {
			if lo, err = strconv.ParseUint(loStr, 10, 16); err != nil {
				return false
			}
		}
		if hiStr != "" {
			if hi, err = strconv.ParseUint(hiStr, 10, 16); err != nil {
				return false
			}
		}
		return lo <= hi
	}
	_, err := strconv.ParseUint(p, 10, 16)
	return err == nil
}

// Validate item is either a valid ip or ip range.
func validNetwork(i string) bool {
	_, _, err := net.ParseCIDR(i)
	if err == nil {
		return true
	}
	if net.ParseIP(i) != nil {
		return true
	}
	return false
}

// Validate every item is either a valid ip or ip range.
func validNetworks(nets []string) bool {
	return validGroupItems(nets, 0, validNetAtom)
}

// Validate a single address, address range or address variable.
func validNetAtom(n string) bool {
	switch {
	case n == "any":
		return true
	case validVarName(n):
		return true
	default:
		return validNetwork(n)
	}
}

// direction decodes an IDS rule direction based on its key.
func (r *Rule) direction(key item) error {
	if key.typ != itemDirection {
		panic("item is not a direction")
	}
	switch key.value {
	case "->":
		r.Bidirectional = false
		r.Transactional = false
	case "<>":
		r.Bidirectional = true
		r.Transactional = false
	case "=>":
		r.Bidirectional = false
		r.Transactional = true
	default:
		return fmt.Errorf("invalid direction operator %q", key.value)
	}
	return nil
}

// parseState holds the state carried between the options of a single rule.
type parseState struct {
	// dataPosition is the sticky buffer applied to the matchers that follow.
	dataPosition DataPos
	// frameName is the frame name when dataPosition is framePos.
	frameName string
	// dataDirection is the optional direction modifier ("to_server" or "to_client") on a sticky buffer.
	dataDirection string
	// activeTransforms are the transforms applied to the matchers that follow.
	activeTransforms []*Transform
	// dataInstance counts back to back selections of the same multi-buffer.
	dataInstance int
}

// cloneTransforms returns a deep copy of the active transforms slice so that
// matchers do not share underlying backing arrays or Transform pointers.
func (st *parseState) cloneTransforms() []*Transform {
	return Transforms(st.activeTransforms).clone()
}

// option decodes an IDS rule option based on its key.
func (r *Rule) option(key item, l *lexer, st *parseState) error {
	if key.typ != itemOptionKey {
		panic("item is not an option key")
	}
	key.value = strings.ToLower(key.value)
	switch {
	// TODO: Many of these simple tags could be factored into nicer structures.
	case inSlice(key.value, []string{"classtype", "flow", "tag", "priority", "app-layer-state",
		"flags", "tcp.flags", "ipopts", "ip_proto", "geoip", "fragbits", "fragoffset", "tos",
		"window", "app-layer-event", "decode-event", "stream-event", "engine-event", "snmp.version",
		"snmp.pdu_type", "http2.frametype", "http2.errorcode", "http2.priority", "http2.window",
		"http2.size_update", "http2.settings",
		"dnp3_func", "dnp3_ind", "krb5_err_code", "dns.opcode",
		"ipv4-csum", "tcpv4-csum", "udpv4-csum", "icmpv4-csum", "tcpv6-csum", "udpv6-csum", "icmpv6-csum", "igmp-csum",
		"filemagic", "fileext", "filemd5", "filesha1", "filesha256", "filename", "ftpdata_command",
		"dce_iface", "dce_opnum", "dcerpc.iface", "dcerpc.opnum",
		"lua", "luajit",
		"asn1", "config", "rpc"}):
		nextItem := l.nextItem()
		negate := false
		if nextItem.typ == itemNot {
			negate = true
			nextItem = l.nextItem()
		}
		if nextItem.typ != itemOptionValue && nextItem.typ != itemOptionValueString {
			return fmt.Errorf("no valid value for %s tag", key.value)
		}
		if r.Tags == nil {
			r.Tags = make(map[string]string)
		}
		if negate {
			r.Tags[key.value] = "!" + nextItem.value
		} else {
			r.Tags[key.value] = nextItem.value
		}
	case key.value == "target":
		nextItem := l.nextItem()
		val := strings.ToLower(nextItem.value)
		if val != "src_ip" && val != "dest_ip" {
			return fmt.Errorf("invalid target value: %q, must be 'src_ip' or 'dest_ip'", nextItem.value)
		}
		r.Target = val
	case key.value == "threshold":
		nextItem := l.nextItem()
		t, err := parseThreshold(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing threshold: %v", err)
		}
		r.Threshold = t
	case key.value == "detection_filter":
		nextItem := l.nextItem()
		df, err := parseDetectionFilter(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing detection_filter: %v", err)
		}
		r.DetectionFilter = df
	case key.value == "requires":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for requires")
		}
		req, err := parseRequires(r.Requires, nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing requires: %v", err)
		}
		r.Requires = req
	case inSlice(key.value, []string{"sameip", "tls.store", "ftpbounce", "noalert", "alert", "bypass",
		"tls_cert_expired", "tls_cert_valid", "tls.cert_expired", "tls.cert_valid", "prefilter"}):
		r.Statements = append(r.Statements, key.value)
	case key.value == "filestore":
		nextItem := l.nextItem()
		f := &Filestore{}
		switch nextItem.typ {
		case itemOptionNoValue:
		case itemOptionValue:
			var err error
			if f, err = parseFilestore(nextItem.value); err != nil {
				return fmt.Errorf("error parsing filestore: %v", err)
			}
		default:
			return fmt.Errorf("invalid value %q for filestore", nextItem.value)
		}
		r.Filestore = f
	case inSlice(key.value, tlsTags):
		t := &TLSTag{
			Key: key.value,
		}
		nextItem := l.nextItem()
		if nextItem.typ == itemNot {
			t.Negate = true
			nextItem = l.nextItem()
		}
		t.Value = nextItem.value
		r.TLSTags = append(r.TLSTags, t)
	case key.value == "app-layer-protocol":
		p := &AppLayerProtocol{}
		nextItem := l.nextItem()
		if nextItem.typ == itemNot {
			p.Negate = true
			nextItem = l.nextItem()
		}
		if nextItem.typ != itemOptionValue && nextItem.typ != itemOptionValueString {
			return errors.New("no valid value for app-layer-protocol")
		}
		p.Value = nextItem.value
		r.AppLayerProtocols = append(r.AppLayerProtocols, p)
	case key.value == "stream_size":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for stream_size")
		}
		sc, err := parseStreamSize(nextItem.value)
		if err != nil {
			return err
		}
		r.StreamMatches = append(r.StreamMatches, sc)
	case key.value == "reference":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for reference")
		}
		refs := strings.SplitN(nextItem.value, ",", 2)
		if len(refs) != 2 {
			return fmt.Errorf("invalid reference definition: %s", refs)
		}
		r.References = append(r.References, &Reference{Type: refs[0], Value: refs[1]})
	case key.value == "metadata":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for metadata")
		}
		metas := metaSplitRE.Split(nextItem.value, -1)
		for _, kv := range metas {
			metaTmp := strings.SplitN(kv, " ", 2)
			if len(metaTmp) != 2 {
				return fmt.Errorf("invalid metadata definition: %s", metaTmp)
			}
			r.Metas = append(r.Metas, &Metadata{Key: strings.TrimSpace(metaTmp[0]), Value: strings.TrimSpace(metaTmp[1])})
		}
	case key.value == "sid":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no value for option sid")
		}
		sid, err := strconv.Atoi(nextItem.value)
		if err != nil {
			return fmt.Errorf("invalid sid %s", nextItem.value)
		}
		r.SID = sid
	case key.value == "rev":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no value for option rev")
		}
		rev, err := strconv.Atoi(nextItem.value)
		if err != nil {
			return fmt.Errorf("invalid rev %s", nextItem.value)
		}
		r.Revision = rev
	case key.value == "msg":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValueString {
			return errors.New("no value for option msg")
		}
		r.Description = unescapeMsg(nextItem.value)
	case key.value == "frame":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue || strings.TrimSpace(nextItem.value) == "" {
			return errors.New("no valid value for frame")
		}
		st.activeTransforms = nil
		st.dataPosition = framePos
		st.frameName = strings.TrimSpace(nextItem.value)
		st.dataDirection = ""
		st.dataInstance = 0
	case isStickyBuffer(key.value):
		prevPos, prevDir := st.dataPosition, st.dataDirection
		st.activeTransforms = nil
		st.frameName = ""
		st.dataDirection = ""
		var d DataPos
		var err error
		if d, err = StickyBuffer(key.value); err != nil {
			return err
		}
		st.dataPosition = d
		nextItem := l.nextItem()
		if nextItem.typ == itemOptionValue {
			dir := strings.ToLower(strings.TrimSpace(nextItem.value))
			if dir != "to_server" && dir != "to_client" {
				return fmt.Errorf("invalid direction %q for sticky buffer %s", nextItem.value, key.value)
			}
			st.dataDirection = dir
		}
		// Suricata 7+ inspects each selection of a multi-buffer as a separate
		// instance, so selecting the active one again is not a no-op.
		if inSlice(key.value, multiBuffers) && d == prevPos && st.dataDirection == prevDir {
			st.dataInstance++
		} else {
			st.dataInstance = 0
		}
	case inSlice(key.value, []string{"dotprefix", "to_lowercase", "to_uppercase", "header_lowercase", "url_decode", "strip_whitespace", "compress_whitespace", "strip_pseudo_headers", "to_sha1", "to_sha256", "to_md5", "domain", "tld"}):
		st.activeTransforms = append(st.activeTransforms, &Transform{Name: key.value})
	case inSlice(key.value, []string{"from_base64", "gunzip", "zlib_deflate"}):
		nextItem := l.nextItem()
		var val string
		if nextItem.typ == itemOptionValue || nextItem.typ == itemOptionValueString {
			val = nextItem.value
		}
		st.activeTransforms = append(st.activeTransforms, &Transform{Name: key.value, Value: val})
	case inSlice(key.value, []string{"pcrexform", "xor", "luaxform"}):
		nextItem := l.nextItem()
		val := nextItem.value
		if nextItem.typ == itemOptionValueString {
			val = `"` + val + `"`
		}
		st.activeTransforms = append(st.activeTransforms, &Transform{Name: key.value, Value: val})
	case inSlice(key.value, []string{"content", "uricontent"}):
		nextItem := l.nextItem()
		negate := false
		if nextItem.typ == itemNot {
			nextItem = l.nextItem()
			negate = true
		}
		if nextItem.typ == itemOptionValueString {
			c, err := parseContent(nextItem.value)
			if err != nil {
				return err
			}
			var options []*ContentOption
			if key.value == "uricontent" {
				options = append(options, &ContentOption{Name: "http_uri"})
			}
			con := &Content{
				DataPosition:  st.dataPosition,
				FrameName:     st.frameName,
				DataDirection: st.dataDirection,
				DataInstance:  st.dataInstance,
				Pattern:       c,
				Negate:        negate,
				Options:       options,
				Transforms:    st.cloneTransforms(),
			}
			r.Matchers = append(r.Matchers, con)
		} else {
			return fmt.Errorf("invalid type %v for option content", nextItem.typ)
		}
	case inSlice(key.value, []string{"http_cookie", "http_raw_cookie", "http_method", "http_header", "http_raw_header",
		"http_uri", "http_raw_uri", "http_user_agent", "http_stat_code", "http_stat_msg",
		"http_client_body", "http_server_body", "http_host", "http_raw_host",
		"nocase", "rawbytes", "startswith", "endswith"}):
		lastContent := r.LastContent()
		if lastContent == nil {
			return fmt.Errorf("invalid content option %q with no content match", key.value)
		}
		lastContent.Options = append(lastContent.Options, &ContentOption{Name: key.value})
	case inSlice(key.value, []string{"depth", "distance", "offset", "within"}):
		lastContent := r.LastContent()
		if lastContent == nil {
			return fmt.Errorf("invalid content option %q with no content match", key.value)
		}
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return fmt.Errorf("no value for content option %s", key.value)
		}

		lastContent.Options = append(lastContent.Options, &ContentOption{Name: key.value, Value: nextItem.value})

	case key.value == "replace":
		lastContent := r.LastContent()
		if lastContent == nil {
			return fmt.Errorf("invalid content option %q with no content match", key.value)
		}
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValueString {
			return fmt.Errorf("no value for content option %s", key.value)
		}
		lastContent.Options = append(lastContent.Options, &ContentOption{Name: key.value, Value: nextItem.value})

	case key.value == "fast_pattern":
		lastContent := r.LastContent()
		if lastContent == nil {
			return fmt.Errorf("invalid content option %q with no content match", key.value)
		}
		var (
			only   bool
			offset int
			length int
		)
		nextItem := l.nextItem()
		if nextItem.typ == itemOptionValue {
			v := nextItem.value
			switch {
			case v == "only":
				only = true
			case strings.Contains(v, ","):
				s := strings.Split(v, ",")
				i, err := strconv.Atoi(s[0])
				if err != nil {
					return fmt.Errorf("fast_pattern offset is not an int: %s; %s", s[0], err)
				}
				offset = i
				i, err = strconv.Atoi(s[1])
				if err != nil {
					return fmt.Errorf("fast_pattern length is not an int: %s; %s", s[1], err)
				}
				length = i
			}
		}
		lastContent.FastPattern = FastPattern{true, only, offset, length}
	case key.value == "pcre":
		nextItem := l.nextItem()
		negate := false
		if nextItem.typ == itemNot {
			nextItem = l.nextItem()
			negate = true
		}
		if nextItem.typ == itemOptionValueString {
			p, err := parsePCRE(unquote(nextItem.value))
			if err != nil {
				return err
			}
			p.DataPosition = st.dataPosition
			p.FrameName = st.frameName
			p.DataDirection = st.dataDirection
			p.DataInstance = st.dataInstance
			p.Negate = negate
			p.Transforms = st.cloneTransforms()
			r.Matchers = append(r.Matchers, p)
		} else {
			return fmt.Errorf("invalid type %v for option pcre", nextItem.typ)
		}
	case inSlice(key.value, allbyteMatchTypeNames()):
		k, err := byteMatcher(key.value)
		if err != nil {
			return fmt.Errorf("%s is not a supported byteMatchType keyword", key.value)
		}

		// Handle negation logic here, don't want to pass lexer to parseByteMatch.
		nextItem := l.nextItem()
		var negate bool
		if k == isDataAt && nextItem.typ == itemNot {
			negate = true
			nextItem = l.nextItem()
		}

		var b *ByteMatch
		// Parse base64_decode differently as it has odd semantics.
		if k == b64Decode {
			b, err = parseBase64Decode(k, nextItem.value)
			if err != nil {
				return fmt.Errorf("could not parse base64Decode: %v", err)
			}
			// base64_decode allows NumBytes to be empty, an int or a variable.
			if b.NumBytes != "" {
				if i, err := strconv.Atoi(b.NumBytes); err != nil {
					// NumBytes is not an int, check if it is a variable from byte_extract.
					if !r.HasVar(b.NumBytes) {
						return fmt.Errorf("number of bytes is not an int, or an extracted variable: %s; %s", b.NumBytes, err)
					}
				} else if i < 1 {
					return fmt.Errorf("bytes must be positive, non-zero values only: %d", i)
				}
			}
		} else {
			b, err = parseByteMatch(k, nextItem.value)
			if err != nil {
				return fmt.Errorf("could not parse byteMatch: %v", err)
			}
			if _, err := strconv.Atoi(b.NumBytes); err != nil {
				// NumBytes is not an int, check if it is a variable from byte_extract.
				if !r.HasVar(b.NumBytes) {
					return fmt.Errorf("number of bytes is not an int, or an extracted variable: %s; %s", b.NumBytes, err)
				}
			}
		}

		if b.Offset != "" {
			if _, err := strconv.Atoi(b.Offset); err != nil {
				if !r.HasVar(b.Offset) {
					return fmt.Errorf("offset is not an int, or an extracted variable: %s; %s", b.Offset, err)
				}
			}
		}

		b.Negate = negate
		b.DataPosition = st.dataPosition
		b.FrameName = st.frameName
		b.DataDirection = st.dataDirection
		b.DataInstance = st.dataInstance
		b.Transforms = st.cloneTransforms()

		r.Matchers = append(r.Matchers, b)
	case inSlice(key.value, allLenMatchTypeNames()):
		k, err := lenMatcher(key.value)
		if err != nil {
			return fmt.Errorf("%s is not a support lenMatch keyword", key.value)
		}
		nextItem := l.nextItem()
		// Suricata's integer keywords take an optional leading '!' meaning the
		// comparison must not match (e.g. dsize:!9), which the lexer emits as
		// its own item.
		var negate bool
		if nextItem.typ == itemNot {
			negate = true
			nextItem = l.nextItem()
			// Suricata takes the comparison unquoted, so dsize:!"9" is invalid.
			if nextItem.typ != itemOptionValue {
				return fmt.Errorf("invalid negated value for %s: %s", key.value, nextItem.value)
			}
		}
		m, err := parseLenMatch(k, negate, nextItem.value)
		if err != nil {
			return fmt.Errorf("could not parse LenMatch: %v", err)
		}
		m.DataPosition = st.dataPosition
		m.FrameName = st.frameName
		m.DataDirection = st.dataDirection
		m.DataInstance = st.dataInstance
		m.Transforms = st.cloneTransforms()
		r.Matchers = append(r.Matchers, m)
	case key.value == "flowbits":
		nextItem := l.nextItem()
		fb, err := parseFlowbit(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing flowbit: %v", err)
		}
		r.Flowbits = append(r.Flowbits, fb)
	case key.value == "xbits":
		nextItem := l.nextItem()
		xb, err := parseXbit(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing xbits: %v", err)
		}
		r.Xbits = append(r.Xbits, xb)
	case key.value == "flowint":
		nextItem := l.nextItem()
		fi, err := parseFlowint(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing flowint: %v", err)
		}
		r.Flowints = append(r.Flowints, fi)
	case key.value == "hostbits":
		nextItem := l.nextItem()
		hb, err := parseHostbit(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing hostbits: %v", err)
		}
		r.Hostbits = append(r.Hostbits, hb)
	case key.value == "iprep":
		nextItem := l.nextItem()
		ir, err := parseIPRep(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing iprep: %v", err)
		}
		r.IPReps = append(r.IPReps, ir)
	case key.value == "dataset":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for dataset")
		}
		ds, err := parseDataset(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing dataset: %v", err)
		}
		ds.DataPosition = st.dataPosition
		ds.FrameName = st.frameName
		ds.DataDirection = st.dataDirection
		ds.DataInstance = st.dataInstance
		ds.Transforms = st.cloneTransforms()
		r.Matchers = append(r.Matchers, ds)
	case key.value == "datarep":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for datarep")
		}
		dr, err := parseDataRep(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing datarep: %v", err)
		}
		dr.DataPosition = st.dataPosition
		dr.FrameName = st.frameName
		dr.DataDirection = st.dataDirection
		dr.DataInstance = st.dataInstance
		dr.Transforms = st.cloneTransforms()
		r.Matchers = append(r.Matchers, dr)
	case key.value == "entropy":
		nextItem := l.nextItem()
		if nextItem.typ != itemOptionValue {
			return errors.New("no valid value for entropy")
		}
		e, err := parseEntropy(nextItem.value)
		if err != nil {
			return fmt.Errorf("error parsing entropy: %v", err)
		}
		e.DataPosition = st.dataPosition
		e.FrameName = st.frameName
		e.DataDirection = st.dataDirection
		e.DataInstance = st.dataInstance
		e.Transforms = st.cloneTransforms()
		r.Matchers = append(r.Matchers, e)
	case key.value == "absent":
		nextItem := l.nextItem()
		var orElse bool
		switch nextItem.typ {
		case itemOptionNoValue:
		case itemOptionValue:
			if strings.TrimSpace(nextItem.value) != "or_else" {
				return fmt.Errorf("invalid value %q for absent", nextItem.value)
			}
			orElse = true
		default:
			return fmt.Errorf("invalid value %q for absent", nextItem.value)
		}
		r.Matchers = append(r.Matchers, &Absent{
			DataPosition:  st.dataPosition,
			FrameName:     st.frameName,
			DataDirection: st.dataDirection,
			DataInstance:  st.dataInstance,
			Transforms:    st.cloneTransforms(),
			OrElse:        orElse,
		})
	default:
		return &UnsupportedOptionError{
			Options: []string{key.value},
		}
	}
	return nil
}

// UnsupportedOptionError contains a partially parsed rule, and the options that aren't
// supported for parsing.
type UnsupportedOptionError struct {
	Rule    *Rule
	Options []string
}

// Error returns a string for UnsupportedOptionError
func (uoe *UnsupportedOptionError) Error() string {
	return fmt.Sprintf("rule contains unsupported option(s): %s", strings.Join(uoe.Options, ","))
}

// parseRuleAux parses an IDS rule, optionally ignoring comments.
func parseRuleAux(rule string, commented bool) (*Rule, error) {
	l, err := lex(rule)
	if err != nil {
		return nil, err
	}
	defer l.close()
	st := &parseState{dataPosition: pktData}
	r := &Rule{}
	var unsupportedOptions = make([]string, 0, 3)
	for item := l.nextItem(); item.typ != itemEOR && item.typ != itemEOF && err == nil; item = l.nextItem() {
		switch item.typ {
		case itemComment:
			if r.Action != "" || commented {
				// Ignore comment ending rule.
				return r, nil
			}
			err = r.comment(item)
			// Error here means that the comment was not a commented rule.
			// So we're not parsing a rule and we need to break out.
			if err != nil {
				break
			}
			// This line was a commented rule.
			return r, nil
		case itemAction:
			err = r.action(item)
		case itemProtocol:
			err = r.protocol(item)
		case itemSourceAddress, itemDestinationAddress, itemSourcePort, itemDestinationPort:
			err = r.network(item)
		case itemDirection:
			err = r.direction(item)
		case itemOptionKey:
			err = r.option(item, l, st)
			// We will continue to parse a rule with unsupported options.
			if uerr, ok := err.(*UnsupportedOptionError); ok {
				unsupportedOptions = append(unsupportedOptions, uerr.Options...)
				// This is ugly but allows the parsing to continue.
				err = nil
			}
		case itemError:
			err = errors.New(item.value)
		}
		// Unrecoverable parse error.
		if err != nil {
			return nil, err
		}
	}

	// If we encountered one or more unsupported keys, return an UnsupportedOptionError.
	if len(unsupportedOptions) > 0 {
		return nil, &UnsupportedOptionError{
			Rule:    r,
			Options: unsupportedOptions,
		}
	}

	return r, nil
}

// ParseRule parses an IDS rule and returns a struct describing the rule.
func ParseRule(rule string) (*Rule, error) {
	return parseRuleAux(rule, false)
}

// ParseRules reads from an io.Reader and returns all rules parsed from the stream.
func ParseRules(r io.Reader) ([]*Rule, error) {
	scanner := NewRuleScanner(r)
	var rules []*Rule
	for scanner.Scan() {
		rules = append(rules, scanner.Rule())
	}
	if err := scanner.Err(); err != nil {
		return rules, err
	}
	return rules, nil
}
