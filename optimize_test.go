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

package gonids

import (
	"testing"

	"github.com/kylelemons/godebug/pretty"
)

func TestOptimizeHTTP(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Rule
		output  *Rule
		wantMod bool
	}{
		{
			name: "already http",
			input: &Rule{
				Protocol: "http",
			},
			wantMod: false,
		},
		{
			name: "content option change",
			input: &Rule{
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"$HTTP_PORTS"},
				},
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
			},
			output: &Rule{
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "http_optimize",
					},
				},
			},
			wantMod: true,
		},
		{
			name: "sticky buffer change",
			input: &Rule{
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"$HTTP_PORTS"},
				},
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpProtocol,
						Pattern:      []byte("AA"),
					},
				},
			},
			output: &Rule{
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpProtocol,
						Pattern:      []byte("AA"),
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "http_optimize",
					},
				},
			},
			wantMod: true,
		},
	} {
		gotMod := tt.input.OptimizeHTTP()
		// Expected modification.
		if gotMod != tt.wantMod {
			t.Fatalf("%s: gotMod %v; expected %v", tt.name, gotMod, tt.wantMod)
		}
		// Actual modifications correctness.
		diff := pretty.Compare(tt.output, tt.input)
		if tt.wantMod && diff != "" {
			t.Fatalf("diff (-got +want):\n%s", diff)
		}
	}
}

func TestSnortURILenFix(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Rule
		output  *Rule
		wantMod bool
	}{
		{
			name: "urilen exact raw",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:    uriLen,
						Num:     3,
						Options: []string{"raw"},
					},
				},
			},
			wantMod: false,
		},
		{
			name: "urilen exact norm",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:    uriLen,
						Num:     3,
						Options: []string{"norm"},
					},
				},
			},
			wantMod: false,
		},
		{
			name: "urilen range",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     uriLen,
						Min:      3,
						Max:      7,
						Operator: "<>",
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     uriLen,
						Min:      2,
						Max:      8,
						Operator: "<>",
						Options:  []string{"raw"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_urilen"},
				},
			},
			wantMod: true,
		},
		{
			name: "urilen exact",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind: uriLen,
						Num:  3,
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:    uriLen,
						Num:     3,
						Options: []string{"raw"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_urilen"},
				},
			},
			wantMod: true,
		},
		{
			name: "urilen range norm",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     uriLen,
						Min:      3,
						Max:      7,
						Operator: "<>",
						Options:  []string{"norm"},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     uriLen,
						Min:      2,
						Max:      8,
						Operator: "<>",
						Options:  []string{"norm"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_urilen"},
				},
			},
			wantMod: true,
		},
		{
			name: "no urilen",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     dSize,
						Num:      100,
						Operator: ">",
					},
					&LenMatch{
						Kind: iType,
						Num:  8,
					},
				},
			},
			wantMod: false,
		},
		{
			name: "urilen with dsize",
			input: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     dSize,
						Num:      100,
						Operator: ">",
					},
					&LenMatch{
						Kind: uriLen,
						Num:  3,
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&LenMatch{
						Kind:     dSize,
						Num:      100,
						Operator: ">",
					},
					&LenMatch{
						Kind:    uriLen,
						Num:     3,
						Options: []string{"raw"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_urilen"},
				},
			},
			wantMod: true,
		},
	} {
		gotMod := tt.input.SnortURILenFix()
		// Expected modification.
		if gotMod != tt.wantMod {
			t.Fatalf("%s: gotMod %v; expected %v", tt.name, gotMod, tt.wantMod)
		}
		// Actual modifications correctness.
		diff := pretty.Compare(tt.output, tt.input)
		if tt.wantMod && diff != "" {
			t.Fatalf("diff (-got +want):\n%s", diff)
		}
	}
}

func TestSnortHTTPHeaderFix(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Rule
		output  *Rule
		wantMod bool
	}{
		{
			name: "basic test",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foobar\r\n\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foobar\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&ByteMatch{
						Kind:     isDataAt,
						Negate:   true,
						NumBytes: "1",
						Options:  []string{"relative"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_http_header"},
				},
			},

			wantMod: true,
		},
		{
			name: "insert middle",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&Content{
						Pattern: []byte("bar\r\n\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&Content{
						Pattern: []byte("baz"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&Content{
						Pattern: []byte("bar\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&ByteMatch{
						Kind:     isDataAt,
						Negate:   true,
						NumBytes: "1",
						Options:  []string{"relative"},
					},
					&Content{
						Pattern: []byte("baz"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_http_header"},
				},
			},

			wantMod: true,
		},
		{
			name: "adjacent contents",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo\r\n\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&Content{
						Pattern: []byte("bar\r\n\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&ByteMatch{
						Kind:     isDataAt,
						Negate:   true,
						NumBytes: "1",
						Options:  []string{"relative"},
					},
					&Content{
						Pattern: []byte("bar\r\n"),
						Options: []*ContentOption{
							{"http_header", ""},
						},
					},
					&ByteMatch{
						Kind:     isDataAt,
						Negate:   true,
						NumBytes: "1",
						Options:  []string{"relative"},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "snort_http_header"},
				},
			},

			wantMod: true,
		},
	} {
		gotMod := tt.input.SnortHTTPHeaderFix()
		// Expected modification.
		if gotMod != tt.wantMod {
			t.Fatalf("%s: gotMod %v; expected %v", tt.name, gotMod, tt.wantMod)
		}
		// Actual modifications correctness.
		diff := pretty.Compare(tt.output, tt.input)
		if tt.wantMod && diff != "" {
			t.Fatalf("diff (-got +want):\n%s", diff)
		}
	}
}

func TestSnortHTTPHeaderFixString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "content modifier",
			input: `alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"a"; flow:established,to_server; content:"User-Agent|3a| evil|0d 0a 0d 0a|"; http_header; sid:1; rev:1;)`,
			want:  `alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"a"; flow:established,to_server; content:"User-Agent|3A| evil|0D 0A|"; http_header; isdataat:!1,relative; metadata:gonids snort_http_header; sid:1; rev:1;)`,
		},
		{
			name:  "sticky buffer",
			input: `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; file_data; content:"x"; content:"evil|0d 0a 0d 0a|"; http_header; sid:1; rev:1;)`,
			want:  `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; file_data; content:"x"; content:"evil|0D 0A|"; http_header; isdataat:!1,relative; metadata:gonids snort_http_header; sid:1; rev:1;)`,
		},
		{
			name:  "reselected multi-buffer",
			input: `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; file_data; content:"x"; file_data; content:"evil|0d 0a 0d 0a|"; http_header; sid:1; rev:1;)`,
			want:  `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; file_data; content:"x"; file_data; content:"evil|0D 0A|"; http_header; isdataat:!1,relative; metadata:gonids snort_http_header; sid:1; rev:1;)`,
		},
	} {
		r, err := ParseRule(tt.input)
		if err != nil {
			t.Fatalf("%s: ParseRule: %v", tt.name, err)
		}
		if !r.SnortHTTPHeaderFix() {
			t.Fatalf("%s: SnortHTTPHeaderFix returned false", tt.name)
		}
		if got := r.String(); got != tt.want {
			t.Fatalf("%s: got:\n%s\nwant:\n%s", tt.name, got, tt.want)
		}
	}
}

func TestUpgradeToSuri5(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Rule
		output  *Rule
		wantMod bool
	}{
		{
			name: "content modifier",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("/foo.php"),
						Options: []*ContentOption{
							{"http_uri", ""},
						},
					},
					&Content{
						Pattern: []byte("?bar=baz"),
						Options: []*ContentOption{
							{"http_uri", ""},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("/foo.php"),
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("?bar=baz"),
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
		{
			name: "old sticky buffer",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpRequestLine,
						Pattern:      []byte("foo.php"),
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpRequestLine5,
						Pattern:      []byte("foo.php"),
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
		{
			name: "old sticky buffer",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("/foo.php"),
						Options: []*ContentOption{
							{"http_uri", ""},
						},
					},

					&Content{
						DataPosition: httpRequestLine,
						Pattern:      []byte("bar"),
					},
					&Content{
						Pattern: []byte("?baz=bop"),
						Options: []*ContentOption{
							{"http_uri", ""},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("/foo.php"),
					},

					&Content{
						DataPosition: httpRequestLine5,
						Pattern:      []byte("bar"),
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("?baz=bop"),
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
		{
			name: "content modifier with other options",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("/foo.php"),
						Options: []*ContentOption{
							{"http_uri", ""},
							{"nocase", ""},
						},
					},
					&Content{
						Pattern: []byte("?bar=baz"),
						Options: []*ContentOption{
							{"nocase", ""},
							{"http_uri", ""},
							{"distance", "0"},
						},
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("/foo.php"),
						Options: []*ContentOption{
							{"nocase", ""},
						},
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("?bar=baz"),
						Options: []*ContentOption{
							{"nocase", ""},
							{"distance", "0"},
						},
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
		{
			name: "old sticky buffer on other matchers",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: fileData,
						Pattern:      []byte("MZ"),
					},
					&ByteMatch{
						DataPosition: fileData,
						Kind:         bTest,
						NumBytes:     "2",
						Operator:     "=",
						Value:        "17744",
						Offset:       "58",
						Options:      []string{"relative"},
					},
					&PCRE{
						DataPosition: fileData,
						Pattern:      []byte("^MZ"),
					},
					&LenMatch{
						DataPosition: fileData,
						Kind:         bSize,
						Num:          1024,
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: fileData5,
						Pattern:      []byte("MZ"),
					},
					&ByteMatch{
						DataPosition: fileData5,
						Kind:         bTest,
						NumBytes:     "2",
						Operator:     "=",
						Value:        "17744",
						Offset:       "58",
						Options:      []string{"relative"},
					},
					&PCRE{
						DataPosition: fileData5,
						Pattern:      []byte("^MZ"),
					},
					&LenMatch{
						DataPosition: fileData5,
						Kind:         bSize,
						Num:          1024,
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
		{
			name: "old sticky buffer on dataset, datarep, absent, and entropy",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Dataset{
						DataPosition: dnsQuery,
						Cmd:          "isset",
						Name:         "bad-domains",
					},
					&DataRep{
						DataPosition: dnsQuery,
						Name:         "rep-domains",
						Operator:     ">",
						Value:        50,
					},
					&Absent{
						DataPosition: httpReferer,
					},
					&Entropy{
						DataPosition: fileData,
						Operator:     ">",
						Value:        7.5,
					},
				},
			},
			output: &Rule{
				Matchers: []orderedMatcher{
					&Dataset{
						DataPosition: dnsQuery5,
						Cmd:          "isset",
						Name:         "bad-domains",
					},
					&DataRep{
						DataPosition: dnsQuery5,
						Name:         "rep-domains",
						Operator:     ">",
						Value:        50,
					},
					&Absent{
						DataPosition: httpReferer5,
					},
					&Entropy{
						DataPosition: fileData5,
						Operator:     ">",
						Value:        7.5,
					},
				},
				Metas: Metadatas{
					&Metadata{
						Key:   "gonids",
						Value: "upgrade_to_suri5"},
				},
			},

			wantMod: true,
		},
	} {
		gotMod := tt.input.UpgradeToSuri5()
		// Expected modification.
		if gotMod != tt.wantMod {
			t.Fatalf("%s: gotMod %v; expected %v", tt.name, gotMod, tt.wantMod)
		}
		// Actual modifications correctness.
		diff := pretty.Compare(tt.output, tt.input)
		if tt.wantMod && diff != "" {
			t.Fatalf("diff (-got +want):\n%s", diff)
		}
	}
}

// OptimizeHTTP must not turn a negated $HTTP_PORTS into !any: the rule looks
// for HTTP on non-standard ports, and Suricata rejects or never matches !any.
func TestOptimizeHTTPNegatedPorts(t *testing.T) {
	for _, tt := range []struct {
		name string
		rule string
		want string
	}{
		{
			name: "negated destination ports",
			rule: `alert tcp $HOME_NET any -> $EXTERNAL_NET !$HTTP_PORTS (msg:"http on odd port"; content:"GET"; http_method; sid:1; rev:1;)`,
			want: `alert http $HOME_NET any -> $EXTERNAL_NET !$HTTP_PORTS (msg:"http on odd port"; content:"GET"; http_method; metadata:gonids http_optimize; sid:1; rev:1;)`,
		},
		{
			name: "negated source ports",
			rule: `alert tcp $EXTERNAL_NET !$HTTP_PORTS -> $HOME_NET any (msg:"http from odd port"; content:"200"; http_stat_code; sid:1; rev:1;)`,
			want: `alert http $EXTERNAL_NET !$HTTP_PORTS -> $HOME_NET any (msg:"http from odd port"; content:"200"; http_stat_code; metadata:gonids http_optimize; sid:1; rev:1;)`,
		},
		{
			name: "negated port list",
			rule: `alert tcp $HOME_NET any -> $EXTERNAL_NET ![$HTTP_PORTS,8080] (msg:"http on odd port"; content:"GET"; http_method; sid:1; rev:1;)`,
			want: `alert http $HOME_NET any -> $EXTERNAL_NET ![$HTTP_PORTS,8080] (msg:"http on odd port"; content:"GET"; http_method; metadata:gonids http_optimize; sid:1; rev:1;)`,
		},
		{
			name: "plain ports still made port independent",
			rule: `alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"http"; content:"GET"; http_method; sid:1; rev:1;)`,
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"http"; content:"GET"; http_method; metadata:gonids http_optimize; sid:1; rev:1;)`,
		},
		{
			name: "plain source ports still made port independent",
			rule: `alert tcp $EXTERNAL_NET $HTTP_PORTS -> $HOME_NET any (msg:"http from standard port"; content:"200"; http_stat_code; sid:1; rev:1;)`,
			want: `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"http from standard port"; content:"200"; http_stat_code; metadata:gonids http_optimize; sid:1; rev:1;)`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ParseRule(tt.rule)
			if err != nil {
				t.Fatalf("%s: ParseRule: %v", tt.name, err)
			}
			if !r.OptimizeHTTP() {
				t.Fatalf("%s: OptimizeHTTP() = false; expected true", tt.name)
			}
			if got := r.String(); got != tt.want {
				t.Errorf("%s: got %v; expected %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestUpgradeToSuri5String(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "byte_test on old sticky buffer",
			input: `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; flow:established,to_client; file_data; content:"MZ"; depth:2; byte_test:2,=,17744,58,relative; sid:1; rev:1;)`,
			want:  `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"a"; flow:established,to_client; file.data; content:"MZ"; depth:2; byte_test:2,=,17744,58,relative; metadata:gonids upgrade_to_suri5; sid:1; rev:1;)`,
		},
		{
			name:  "pcre on old sticky buffer",
			input: `alert dns any any -> any any (msg:"b"; dns_query; content:"evil"; nocase; pcre:"/^evil\d+\.com$/"; sid:2; rev:1;)`,
			want:  `alert dns any any -> any any (msg:"b"; dns.query; content:"evil"; nocase; pcre:"/^evil\d+\.com$/"; metadata:gonids upgrade_to_suri5; sid:2; rev:1;)`,
		},
		{
			name:  "isdataat and bsize on old sticky buffer",
			input: `alert http any any -> any any (msg:"c"; file_data; content:"MZ"; startswith; isdataat:!1024,relative; bsize:<1024; sid:3; rev:1;)`,
			want:  `alert http any any -> any any (msg:"c"; file.data; content:"MZ"; startswith; isdataat:!1024,relative; bsize:<1024; metadata:gonids upgrade_to_suri5; sid:3; rev:1;)`,
		},
		{
			name:  "content modifier leaves following matcher on pkt_data",
			input: `alert tcp any any -> any any (msg:"d"; content:"/foo.php"; http_uri; pkt_data; byte_test:1,=,65,0; sid:4; rev:1;)`,
			want:  `alert tcp any any -> any any (msg:"d"; http.uri; content:"/foo.php"; pkt_data; byte_test:1,=,65,0; metadata:gonids upgrade_to_suri5; sid:4; rev:1;)`,
		},
		{
			name:  "raw host content modifier",
			input: `alert http any any -> any any (msg:"e"; content:"evil.com"; http_raw_host; sid:5; rev:1;)`,
			want:  `alert http any any -> any any (msg:"e"; http.host.raw; content:"evil.com"; metadata:gonids upgrade_to_suri5; sid:5; rev:1;)`,
		},
	} {
		r, err := ParseRule(tt.input)
		if err != nil {
			t.Fatalf("%s: ParseRule: %v", tt.name, err)
		}
		if !r.UpgradeToSuri5() {
			t.Fatalf("%s: UpgradeToSuri5 returned false", tt.name)
		}
		if got := r.String(); got != tt.want {
			t.Fatalf("%s: got:\n%s\nwant:\n%s", tt.name, got, tt.want)
		}
	}
}

func TestSnortHTTPHeaderFixCopiesTransforms(t *testing.T) {
	c := &Content{
		Pattern:    []byte("foobar\r\n\r\n"),
		Transforms: Transforms{{Name: "to_lowercase"}},
		Options:    []*ContentOption{{"http_header", ""}},
	}
	r := &Rule{Matchers: []orderedMatcher{c}}
	if !r.SnortHTTPHeaderFix() {
		t.Fatal("SnortHTTPHeaderFix: expected the rule to be modified")
	}
	if len(r.Matchers) != 2 {
		t.Fatalf("got %d matchers; expected 2", len(r.Matchers))
	}
	b, ok := r.Matchers[1].(*ByteMatch)
	if !ok {
		t.Fatalf("got %T; expected *ByteMatch", r.Matchers[1])
	}
	if diff := pretty.Compare(b.Transforms, c.Transforms); diff != "" {
		t.Errorf("isdataat transforms diff (-got +want):\n%s", diff)
	}
	if len(b.Transforms) == 1 && b.Transforms[0] == c.Transforms[0] {
		t.Error("isdataat shares a *Transform with the content; expected a copy")
	}
}
