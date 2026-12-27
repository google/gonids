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
	"reflect"
	"regexp"
	"testing"

	"github.com/kylelemons/godebug/pretty"
)

func TestContentToRegexp(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Content
		want    string
		wantErr bool
	}{
		{
			name: "simple content",
			input: &Content{
				Pattern: []byte("abcd"),
			},
			want: `abcd`,
		},
		{
			name: "escaped content",
			input: &Content{
				Pattern: []byte("abcd;ef"),
			},
			want: `abcd;ef`,
		},
		{
			name: "complex escaped content",
			input: &Content{
				Pattern: []byte("abcd;:\r\ne\rf"),
			},
			want: `abcd;:\.\.e\.f`,
		},
	} {
		got := tt.input.ToRegexp()
		if !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("%s: got %v; expected %v", tt.name, got, tt.want)
		}
	}
}

func TestContentFormatPattern(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Content
		want    string
		wantErr bool
	}{
		{
			name: "simple content",
			input: &Content{
				Pattern: []byte("abcd"),
			},
			want: "abcd",
		},
		{
			name: "escaped content",
			input: &Content{
				Pattern: []byte("abcd;ef"),
			},
			want: "abcd|3B|ef",
		},
		{
			name: "complex escaped content",
			input: &Content{
				Pattern: []byte("abcd;:\r\ne\rf"),
			},
			want: "abcd|3B 3A 0D 0A|e|0D|f",
		},
		{
			name: "backslash",
			input: &Content{
				Pattern: []byte(`C:\WINDOWS\system32\`),
			},
			want: `C|3A 5C|WINDOWS|5C|system32|5C|`,
		},
		{
			name: "content with hex pipe",
			input: &Content{
				Pattern: []byte(`C|B`),
			},
			want: `C|7C|B`,
		},
		{
			name: "escaped characters",
			input: &Content{
				Pattern: []byte(`A\B;C":`),
			},
			want: `A|5C|B|3B|C|22 3A|`,
		},
	} {
		got := tt.input.FormatPattern()
		if !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("%s: got %v; expected %v", tt.name, got, tt.want)
		}
	}
}

func TestFastPatternString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input FastPattern
		want  string
	}{
		{
			name: "fast_pattern",
			input: FastPattern{
				Enabled: true,
			},
			want: "fast_pattern;",
		},
		{
			name: "fast_pattern:only;",
			input: FastPattern{
				Enabled: true,
				Only:    true,
			},
			want: "fast_pattern:only;",
		},
		{
			name: "fast_pattern:`chop`",
			input: FastPattern{
				Enabled: true,
				Offset:  2,
				Length:  5,
			},
			want: "fast_pattern:2,5;",
		},
		{
			name: "fast_pattern:`chop` with 0",
			input: FastPattern{
				Enabled: true,
				Offset:  0,
				Length:  5,
			},
			want: "fast_pattern:0,5;",
		},
		{
			name: "invalid state",
			input: FastPattern{
				Enabled: true,
				Only:    true,
				Offset:  2,
				Length:  5,
			},
			want: "",
		},
		{
			name: "not enabled",
			input: FastPattern{
				Only:   true,
				Offset: 2,
				Length: 5,
			},
			want: "",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v; expected %v", tt.name, got, tt.want)
		}
	}
}

func TestContentOptionString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input ContentOption
		want  string
	}{
		{
			name: "no value",
			input: ContentOption{
				Name: "http_uri",
			},
			want: "http_uri;",
		},
		{
			name: "value",
			input: ContentOption{
				Name:  "depth",
				Value: "0",
			},
			want: "depth:0;",
		},
		{
			name: "invalid value",
			input: ContentOption{
				Name:  "http_uri",
				Value: "1",
			},
			want: "http_uri;",
		},
		{
			name: "replace string value",
			input: ContentOption{
				Name:  "replace",
				Value: "bar",
			},
			want: `replace:"bar";`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v; expected %v", tt.name, got, tt.want)
		}
	}
}

func TestReferenceString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Reference
		want  string
	}{
		{
			name: "url",
			input: Reference{
				Type:  "url",
				Value: "www.google.com",
			},
			want: "reference:url,www.google.com;",
		},
		{
			name: "md5",
			input: Reference{
				Type:  "md5",
				Value: "2aee1c40199c7754da766e61452612cc",
			},
			want: "reference:md5,2aee1c40199c7754da766e61452612cc;",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v; expected %v", tt.name, got, tt.want)
		}
	}
}

func TestMetdatasString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Metadatas
		want  string
	}{
		{
			name: "one meta",
			input: Metadatas{
				&Metadata{
					Key:   "foo",
					Value: "bar",
				},
			},
			want: "metadata:foo bar;",
		},
		{
			name: "three meta",
			input: Metadatas{
				&Metadata{
					Key:   "created_at",
					Value: "2019_01_01",
				},
				&Metadata{
					Key:   "updated_at",
					Value: "2019_01_07",
				},
				&Metadata{
					Key:   "target",
					Value: "Windows",
				},
			},
			want: "metadata:created_at 2019_01_01, updated_at 2019_01_07, target Windows;",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestNetString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input []string
		want  string
	}{
		{
			name:  "one net",
			input: []string{"$HOME_NET"},
			want:  "$HOME_NET",
		},
		{
			name:  "three nets",
			input: []string{"$HOME_NET", "!$FOO_NET", "192.168.0.0/16"},
			want:  "[$HOME_NET,!$FOO_NET,192.168.0.0/16]",
		},
		{
			name:  "grouped ports",
			input: []string{"1:80", "![2,4]", "[6,7,8]"},
			want:  "[1:80,![2,4],[6,7,8]]",
		},
		{
			name:  "grouped networks",
			input: []string{"192.168.0.0/16", "![192.168.86.0/24,192.168.87.0/24]"},
			want:  "[192.168.0.0/16,![192.168.86.0/24,192.168.87.0/24]]",
		},
		{
			name:  "single list item",
			input: []string{"1.1.1.1,1.1.1.2"},
			want:  "[1.1.1.1,1.1.1.2]",
		},
	} {
		got := netString(tt.input)
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestNetworkString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Network
		want  string
	}{
		{
			name: "simple net",
			input: Network{
				Nets:  []string{"$HOME_NET"},
				Ports: []string{"$HTTP_PORTS"},
			},
			want: "$HOME_NET $HTTP_PORTS",
		},
		{
			name: "complex net",
			input: Network{
				Nets:  []string{"$HOME_NET", "!$FOO_NET", "192.168.0.0/16"},
				Ports: []string{"$HTTP_PORTS", "!53", "$BAR_PORTS"},
			},
			want: "[$HOME_NET,!$FOO_NET,192.168.0.0/16] [$HTTP_PORTS,!53,$BAR_PORTS]",
		},
		{
			name: "grouped ports",
			input: Network{
				Nets:  []string{"$HOME_NET", "!$FOO_NET", "192.168.0.0/16"},
				Ports: []string{"1:80", "![2,4]", "[6,7,8]"},
			},
			want: "[$HOME_NET,!$FOO_NET,192.168.0.0/16] [1:80,![2,4],[6,7,8]]",
		},
		{
			name: "grouped networks",
			input: Network{
				Nets:  []string{"192.168.0.0/16", "[192.168.86.0/24,192.168.87.0/24]"},
				Ports: []string{"$HTTP_PORTS", "!53", "$BAR_PORTS"},
			},
			want: "[192.168.0.0/16,[192.168.86.0/24,192.168.87.0/24]] [$HTTP_PORTS,!53,$BAR_PORTS]",
		},
		{
			name: "negated networks",
			input: Network{
				NegateNets: true,
				Nets:       []string{"192.168.0.0/16", "[192.168.86.0/24,192.168.87.0/24]"},
				Ports:      []string{"$HTTP_PORTS", "!53", "$BAR_PORTS"},
			},
			want: "![192.168.0.0/16,[192.168.86.0/24,192.168.87.0/24]] [$HTTP_PORTS,!53,$BAR_PORTS]",
		},
		{
			name: "negated list as single item",
			input: Network{
				NegateNets:  true,
				Nets:        []string{"1.1.1.1,1.1.1.2"},
				NegatePorts: true,
				Ports:       []string{"80,443"},
			},
			want: "![1.1.1.1,1.1.1.2] ![80,443]",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestByteMatchString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input ByteMatch
		want  string
	}{
		{
			name: "byte_test basic",
			input: ByteMatch{
				Kind:     bTest,
				NumBytes: "3",
				Operator: ">",
				Value:    "300",
				Offset:   "42",
			},
			want: `byte_test:3,>,300,42;`,
		},
		{
			name: "byte_jump basic",
			input: ByteMatch{
				Kind:     bJump,
				NumBytes: "3",
				Offset:   "42",
			},
			want: `byte_jump:3,42;`,
		},
		{
			name: "byte_extract basic",
			input: ByteMatch{
				Kind:     bExtract,
				NumBytes: "3",
				Offset:   "42",
				Variable: "foobar",
			},
			want: `byte_extract:3,42,foobar;`,
		},
		{
			name: "byte_test options",
			input: ByteMatch{
				Kind:     bTest,
				NumBytes: "3",
				Operator: ">",
				Value:    "300",
				Offset:   "42",
				Options:  []string{"string", "dec"},
			},
			want: `byte_test:3,>,300,42,string,dec;`,
		},
		{
			name: "byte_jump options",
			input: ByteMatch{
				Kind:     bJump,
				NumBytes: "3",
				Offset:   "42",
				Options:  []string{"relative", "post_offset 2", "bitmask 0x03f0"},
			},
			want: `byte_jump:3,42,relative,post_offset 2,bitmask 0x03f0;`,
		},
		{
			name: "byte_extract options",
			input: ByteMatch{
				Kind:     bExtract,
				NumBytes: "3",
				Offset:   "42",
				Variable: "foobar",
				Options:  []string{"relative", "bitmask 0x03ff"},
			},
			want: `byte_extract:3,42,foobar,relative,bitmask 0x03ff;`,
		},
		{
			name: "byte_math",
			input: ByteMatch{
				Kind:     bMath,
				NumBytes: "4",
				Offset:   "0",
				Operator: "+",
				Value:    "6",
				Variable: "length",
				Options:  []string{"relative"},
			},
			want: `byte_math:bytes 4,offset 0,oper +,rvalue 6,result length,relative;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestBase64DecodeString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input ByteMatch
		want  string
	}{
		{
			name: "base64_decode bare",
			input: ByteMatch{
				Kind: b64Decode,
			},
			want: `base64_decode;`,
		},
		{
			name: "base64_decode some options",
			input: ByteMatch{
				Kind:     b64Decode,
				NumBytes: "1",
				Options:  []string{"relative"},
			},
			want: `base64_decode:bytes 1,relative;`,
		},
		{
			name: "base64_decode all options",
			input: ByteMatch{
				Kind:     b64Decode,
				NumBytes: "1",
				Offset:   "2",
				Options:  []string{"relative"},
			},
			want: `base64_decode:bytes 1,offset 2,relative;`,
		},
	} {
		got := tt.input.base64DecodeString()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestTLSTagString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input TLSTag
		want  string
	}{
		{
			name: "simple quoted",
			input: TLSTag{
				Key:   "tls.subject",
				Value: "CN=*.googleusercontent.com",
			},
			want: `tls.subject:"CN=*.googleusercontent.com";`,
		},
		{
			name: "negated quoted",
			input: TLSTag{
				Negate: true,
				Key:    "tls.issuerdn",
				Value:  "CN=Google-Internet-Authority",
			},
			want: `tls.issuerdn:!"CN=Google-Internet-Authority";`,
		},
		{
			name: "simple unquoted",
			input: TLSTag{
				Key:   "tls.version",
				Value: "1.2",
			},
			want: "tls.version:1.2;",
		},
		// TODO(duane): Confirm if negation of this is valid.
		{
			name: "negated unquoted",
			input: TLSTag{
				Negate: true,
				Key:    "tls.version",
				Value:  "1.2",
			},
			want: "tls.version:!1.2;",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestLenMatchString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input *LenMatch
		want  string
	}{
		{
			name: "no operator",
			input: &LenMatch{
				Kind: iCode,
				Num:  3,
			},
			want: `icode:3;`,
		},
		{
			name: "single operator",
			input: &LenMatch{
				Kind:     iCode,
				Operator: ">",
				Num:      3,
			},
			want: `icode:>3;`,
		},
		{
			name: "min and max",
			input: &LenMatch{
				Kind:     iType,
				Operator: "<>",
				Min:      1,
				Max:      2,
			},
			want: `itype:1<>2;`,
		},
		{
			name: "options",
			input: &LenMatch{
				Kind:     uriLen,
				Operator: "<>",
				Min:      1,
				Max:      2,
				Options:  []string{"raw"},
			},
			want: `urilen:1<>2,raw;`,
		},
		{
			name: "filesize",
			input: &LenMatch{
				Kind:     fileSize,
				Num:      10000,
				Operator: "<",
			},
			want: `filesize:<10000;`,
		},
		{
			name: "dsize lte",
			input: &LenMatch{
				Kind:     dSize,
				Num:      500,
				Operator: "<=",
			},
			want: `dsize:<=500;`,
		},
		{
			name: "dsize gte",
			input: &LenMatch{
				Kind:     dSize,
				Num:      500,
				Operator: ">=",
			},
			want: `dsize:>=500;`,
		},
		{
			name: "negated num",
			input: &LenMatch{
				Kind:   dSize,
				Negate: true,
				Num:    9,
			},
			want: `dsize:!9;`,
		},
		{
			name: "explicit equals",
			input: &LenMatch{
				Kind:     bSize,
				Num:      10,
				Operator: "=",
			},
			want: `bsize:=10;`,
		},
		{
			name: "negated explicit equals",
			input: &LenMatch{
				Kind:     dSize,
				Negate:   true,
				Num:      9,
				Operator: "=",
			},
			want: `dsize:!=9;`,
		},
		{
			name: "hyphen range",
			input: &LenMatch{
				Kind:     dSize,
				Min:      0,
				Max:      159,
				Operator: "-",
			},
			want: `dsize:0-159;`,
		},
		{
			name: "negated hyphen range",
			input: &LenMatch{
				Kind:     dSize,
				Negate:   true,
				Min:      0,
				Max:      159,
				Operator: "-",
			},
			want: `dsize:!0-159;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestContentString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Content
		want  string
	}{
		{
			name: "basic",
			input: Content{
				Pattern: []byte("AA"),
			},
			want: `content:"AA";`,
		},
		{
			name: "basic escaped char",
			input: Content{
				Pattern: []byte("AA;"),
			},
			want: `content:"AA|3B|";`,
		},
		{
			name: "negated content",
			input: Content{
				Negate:  true,
				Pattern: []byte("AA"),
			},
			want: `content:!"AA";`,
		},
		{
			name: "content with one option",
			input: Content{
				Pattern: []byte("AA"),
				Options: []*ContentOption{
					{
						Name: "http_uri",
					},
				},
			},
			want: `content:"AA"; http_uri;`,
		},
		{
			name: "content with multiple options",
			input: Content{
				Pattern: []byte("AA"),
				Options: []*ContentOption{
					{
						Name: "http_uri",
					},
					{
						Name:  "depth",
						Value: "0",
					},
				},
			},
			want: `content:"AA"; http_uri; depth:0;`,
		},
		{
			name: "content with multiple options and fast_pattern",
			input: Content{
				Pattern: []byte("AA"),
				Options: []*ContentOption{
					{
						Name: "http_uri",
					},
					{
						Name:  "depth",
						Value: "0",
					},
				},
				FastPattern: FastPattern{
					Enabled: true,
				},
			},
			want: `content:"AA"; http_uri; depth:0; fast_pattern;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestPCREString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input PCRE
		want  string
	}{
		{
			name: "basic",
			input: PCRE{
				Pattern: []byte("foo.*bar"),
				Options: []byte("iU"),
			},
			want: `pcre:"/foo.*bar/iU";`,
		},
		{
			name: "negate",
			input: PCRE{
				Negate:  true,
				Pattern: []byte("foo.*bar"),
				Options: []byte("iU"),
			},
			want: `pcre:!"/foo.*bar/iU";`,
		},
		{
			name: "no options",
			input: PCRE{
				Pattern: []byte("foo.*bar"),
			},
			want: `pcre:"/foo.*bar/";`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestThresholdString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Threshold
		want  string
	}{
		{
			name: "standard limit",
			input: Threshold{
				Type:    "limit",
				Track:   "by_src",
				Count:   1,
				Seconds: 60,
			},
			want: "threshold:type limit, track by_src, count 1, seconds 60;",
		},
		{
			name: "backoff with multiplier",
			input: Threshold{
				Type:       "backoff",
				Track:      "by_flow",
				Count:      1,
				Multiplier: 10,
			},
			want: "threshold:type backoff, track by_flow, count 1, multiplier 10;",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestDetectionFilterString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input DetectionFilter
		want  string
	}{
		{
			name: "standard detection_filter",
			input: DetectionFilter{
				Track:   "by_src",
				Count:   10,
				Seconds: 60,
			},
			want: "detection_filter:track by_src, count 10, seconds 60;",
		},
		{
			name: "with unique_on",
			input: DetectionFilter{
				Track:    "by_dst",
				Count:    5,
				Seconds:  30,
				UniqueOn: "dst_port",
			},
			want: "detection_filter:track by_dst, count 5, seconds 30, unique_on dst_port;",
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestFlowbitsString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input *Flowbit
		want  string
	}{
		{
			name: "action only",
			input: &Flowbit{
				Action: "noalert",
				Value:  "",
			},
			want: `flowbits:noalert;`,
		},
		{
			name: "simple flowbits",
			input: &Flowbit{
				Action: "set",
				Value:  "EvilIP",
			},
			want: `flowbits:set,EvilIP;`,
		},
		{
			name: "reset action",
			input: &Flowbit{
				Action: "reset",
			},
			want: `flowbits:reset;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestXbitsString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input *Xbit
		want  string
	}{
		{
			name: "basic set",
			input: &Xbit{
				Action: "set",
				Name:   "foo",
				Track:  "ip_src",
			},
			want: `xbits:set,foo,track ip_src;`,
		},
		{
			name: "with expire set",
			input: &Xbit{
				Action: "set",
				Name:   "foo",
				Track:  "ip_src",
				Expire: "5",
			},
			want: `xbits:set,foo,track ip_src,expire 5;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestFlowintsString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input *Flowint
		want  string
	}{
		{
			name: "action only",
			input: &Flowint{
				Name:     "foo",
				Modifier: "+",
				Value:    "1",
			},
			want: `flowint:foo,+,1;`,
		},
		{
			name: "isnotset only",
			input: &Flowint{
				Name:     "foo",
				Modifier: "isnotset",
			},
			want: `flowint:foo,isnotset;`,
		},
		{
			name: "extraneous value",
			input: &Flowint{
				Name:     "foo",
				Modifier: "isnotset",
				Value:    "1",
			},
			want: `flowint:foo,isnotset;`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestRuleString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Rule
		want  string
	}{
		{
			name: "rule with tcp.hdr and others",
			input: Rule{
				Action:   "alert",
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "test tcp.hdr",
				Matchers: []orderedMatcher{
					&Content{
						Pattern:      []byte("AA"),
						DataPosition: tcpHdr,
					},
					&Content{
						Pattern:      []byte("BB"),
						DataPosition: udpHdr,
					},
				},
			},
			want: `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"test tcp.hdr"; tcp.hdr; content:"AA"; udp.hdr; content:"BB"; sid:1337; rev:2;)`,
		},
		{
			name: "rule",
			input: Rule{
				Action:   "alert",
				Protocol: "udp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "foo",
				Target:      "src_ip",
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
					},
				},
			},
			want: `alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; content:"AA"; target:src_ip; sid:1337; rev:2;)`,
		},
		{
			name: "rule with datapos",
			input: Rule{
				Action:   "alert",
				Protocol: "udp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "foo",
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
					},
					&Content{
						Pattern:      []byte("BB"),
						DataPosition: fileData,
					},
				},
			},
			want: `alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; content:"AA"; file_data; content:"BB"; sid:1337; rev:2;)`,
		},
		{
			name: "rule with datapos suricata 7",
			input: Rule{
				Action:   "alert",
				Protocol: "tls",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1338,
				Revision:    1,
				Description: "test tls.certs",
				Matchers: []orderedMatcher{
					&Content{
						Pattern:      []byte("Let's Encrypt"),
						DataPosition: tlsCerts,
					},
					&Content{
						Pattern:      []byte{0x00, 0x00, 0x00, 0x00},
						DataPosition: tlsRandom,
					},
					&Content{
						Pattern:      []byte("User-Agent: evil"),
						DataPosition: httpRequestHeader,
					},
					&Content{
						Pattern:      []byte("Server: Apache"),
						DataPosition: httpResponseHeader,
					},
					&Content{
						Pattern:      []byte("PE32 executable"),
						DataPosition: fileMagic,
					},
				},
			},
			want: `alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"test tls.certs"; tls.certs; content:"Let's Encrypt"; tls.random; content:"|00 00 00 00|"; http.request_header; content:"User-Agent|3A| evil"; http.response_header; content:"Server|3A| Apache"; file.magic; content:"PE32 executable"; sid:1338; rev:1;)`,
		},
		{
			name: "rule with flow and tag",
			input: Rule{
				Action:   "alert",
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "foo",
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
					},
				},
				Tags: map[string]string{"flow": "to_server", "app-layer-protocol": "tls"},
			},
			want: `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; flow:to_server; content:"AA"; app-layer-protocol:tls; sid:1337; rev:2;)`,
		},
		{
			name: "rule with pcre",
			input: Rule{
				Action:   "alert",
				Protocol: "udp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "foo",
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
					},
					&PCRE{
						Pattern: []byte("foo.*bar"),
						Options: []byte("Ui"),
					},
				},
			},
			want: `alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; content:"AA"; pcre:"/foo.*bar/Ui"; sid:1337; rev:2;)`,
		},
		{
			name: "rule with pcre",
			input: Rule{
				Action:   "alert",
				Protocol: "udp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "foo",
				Tags: map[string]string{
					"classtype": "trojan-activity",
				},
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("AA"),
					},
				},
			},
			want: `alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; content:"AA"; classtype:trojan-activity; sid:1337; rev:2;)`,
		},
		{
			name: "rule with flowbits",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1223,
				Revision:    3,
				Description: "Flowbits test",
				Flowbits: []*Flowbit{
					{
						Action: "set",
						Value:  "testbits",
					},
					{
						Action: "noalert",
						Value:  "",
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Flowbits test"; flowbits:set,testbits; flowbits:noalert; sid:1223; rev:3;)`,
		},
		{
			name: "rule with flowints",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1223,
				Revision:    3,
				Description: "Flowints test",
				Flowints: []*Flowint{
					{
						Name:     "foo",
						Modifier: ">",
						Value:    "1",
					},
					{
						Name:     "bar",
						Modifier: "+",
						Value:    "1",
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Flowints test"; flowint:foo,>,1; flowint:bar,+,1; sid:1223; rev:3;)`,
		},
		{
			name: "rule with xbits",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1223,
				Revision:    3,
				Description: "Xbits test",
				Xbits: []*Xbit{
					{
						Action: "set",
						Name:   "foo",
						Track:  "ip_src",
					},
					{
						Action: "set",
						Name:   "bar",
						Track:  "ip_src",
						Expire: "60",
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Xbits test"; xbits:set,foo,track ip_src; xbits:set,bar,track ip_src,expire 60; sid:1223; rev:3;)`,
		},
		{
			name: "rule with bsize",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1234,
				Revision:    2,
				Description: "new sticky buffers",
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpMethod,
						Pattern:      []byte("POST"),
					},
					&LenMatch{
						DataPosition: httpURI,
						Kind:         bSize,
						Num:          10,
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("foo"),
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"new sticky buffers"; http.method; content:"POST"; http.uri; bsize:10; content:"foo"; sid:1234; rev:2;)`,
		},
		{
			name: "rule with port and network groups",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"192.168.0.0/16", "![192.168.86.0/24,192.168.87.0/24]"},
					Ports: []string{"1:80", "![2,4]", "[6,7,8]"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1234,
				Revision:    2,
				Description: "grouped network bits",
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpMethod,
						Pattern:      []byte("POST"),
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("foo"),
					},
				},
			},
			want: `alert http [192.168.0.0/16,![192.168.86.0/24,192.168.87.0/24]] [1:80,![2,4],[6,7,8]] -> $EXTERNAL_NET any (msg:"grouped network bits"; http.method; content:"POST"; http.uri; content:"foo"; sid:1234; rev:2;)`,
		},
		{
			name: "rule with sticky buffer before pcre",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1234,
				Revision:    2,
				Description: "pcre new sticky buffer",
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpMethod,
						Pattern:      []byte("POST"),
					},
					&PCRE{
						DataPosition: pktData,
						Pattern:      []byte("foo.*bar"),
						Options:      []byte("i"),
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"pcre new sticky buffer"; http.method; content:"POST"; pkt_data; pcre:"/foo.*bar/i"; sid:1234; rev:2;)`,
		},
		{
			name: "rule with sticky buffer before byte matchers",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1234,
				Revision:    2,
				Description: "byte matcher sticky buffer",
				Matchers: []orderedMatcher{
					&ByteMatch{
						DataPosition: fileData,
						Kind:         isDataAt,
						Negate:       true,
						NumBytes:     "1",
					},
					&Content{
						DataPosition: httpURI,
						Pattern:      []byte("foo"),
					},
					&ByteMatch{
						DataPosition: pktData,
						Kind:         bTest,
						NumBytes:     "1",
						Operator:     "=",
						Value:        "65",
						Offset:       "0",
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"byte matcher sticky buffer"; file_data; isdataat:!1; http.uri; content:"foo"; pkt_data; byte_test:1,=,65,0; sid:1234; rev:2;)`,
		},
		{
			name: "rule with sticky buffer and chained transforms",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1234,
				Revision:    2,
				Description: "chained transforms test",
				Matchers: []orderedMatcher{
					&Content{
						DataPosition: httpURI,
						Transforms: []*Transform{
							{Name: "to_lowercase"},
							{Name: "url_decode"},
						},
						Pattern: []byte("foo"),
					},
				},
			},
			want: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"chained transforms test"; http.uri; to_lowercase; url_decode; content:"foo"; sid:1234; rev:2;)`,
		},
		{
			name: "rule with quotes and semicolons in msg",
			input: Rule{
				Action:   "alert",
				Protocol: "dns",
				Source: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: `DNS query for evil"; flowbits:noalert; reference:url,x`,
			},
			want: `alert dns any any -> any any (msg:"DNS query for evil\"\; flowbits:noalert\; reference:url,x"; sid:1337; rev:2;)`,
		},
		{
			name: "rule with filemagic",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "test filemagic",
				Tags: map[string]string{
					"fileext":   "jpg",
					"filemagic": "PE32 executable",
				},
			},
			want: `alert http any any -> any any (msg:"test filemagic"; fileext:jpg; filemagic:"PE32 executable"; sid:1337; rev:2;)`,
		},
		{
			name: "rule with negated filemagic",
			input: Rule{
				Action:   "alert",
				Protocol: "http",
				Source: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"any"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    2,
				Description: "test negated filemagic",
				Tags: map[string]string{
					"filemagic": "!PE32 executable",
				},
			},
			want: `alert http any any -> any any (msg:"test negated filemagic"; filemagic:!"PE32 executable"; sid:1337; rev:2;)`,
		},
		{
			name: "rule with multiple StreamMatches",
			input: Rule{
				Action:   "alert",
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    1,
				Description: "multi stream_size",
				StreamMatches: []*StreamCmp{
					{Direction: "client", Operator: ">", Number: 10},
					{Direction: "server", Operator: "<", Number: 100},
				},
			},
			want: `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"multi stream_size"; stream_size:client,>,10; stream_size:server,<,100; sid:1337; rev:1;)`,
		},
		{
			name: "rule with multiple AppLayerProtocols",
			input: Rule{
				Action:   "alert",
				Protocol: "tcp",
				Source: Network{
					Nets:  []string{"$HOME_NET"},
					Ports: []string{"any"},
				},
				Destination: Network{
					Nets:  []string{"$EXTERNAL_NET"},
					Ports: []string{"any"},
				},
				SID:         1337,
				Revision:    1,
				Description: "foo",
				AppLayerProtocols: []*AppLayerProtocol{
					{Negate: true, Value: "http"},
					{Negate: true, Value: "tls"},
				},
			},
			want: `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; app-layer-protocol:!http; app-layer-protocol:!tls; sid:1337; rev:1;)`,
		},
	} {
		got := tt.input.String()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestRuleStringTagOrder(t *testing.T) {
	r := Rule{
		Action:   "alert",
		Protocol: "tcp",
		Source: Network{
			Nets:  []string{"$HOME_NET"},
			Ports: []string{"any"},
		},
		Destination: Network{
			Nets:  []string{"$EXTERNAL_NET"},
			Ports: []string{"any"},
		},
		SID:         1337,
		Revision:    2,
		Description: "foo",
		Tags: map[string]string{
			"flow":               "to_server",
			"classtype":          "trojan-activity",
			"app-layer-protocol": "!tls",
			"flags":              "S,12",
			"dsize":              ">11",
		},
	}
	want := `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"foo"; flow:to_server; app-layer-protocol:!tls; classtype:trojan-activity; dsize:>11; flags:S,12; sid:1337; rev:2;)`
	// Map iteration order is random, so check several times.
	for i := 0; i < 20; i++ {
		if got := r.String(); got != want {
			t.Fatalf("got %v -- expected %v", got, want)
		}
	}
}

func TestRE(t *testing.T) {
	for _, tt := range []struct {
		rule string
		want string
	}{
		{
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo"; content:"|28|foo"; content:".AA"; within:40;)`,
			want: `.*\(foo.{0,40}\.AA`,
		},
		{
			// Content holding regexp metacharacters must be escaped so RE()
			// treats them literally rather than as alternation, character
			// classes or quantifiers.
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo"; content:"a|7C|b|5B|c|2A|d";)`,
			want: `.*a\|b\[c\*d`,
		},
		{
			// A negated content requires the pattern to be absent, so it must not
			// become a positive match in the regexp (that would invert the rule).
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo"; content:"evil"; content:!"safe";)`,
			want: `.*evil`,
		},
	} {
		r, err := ParseRule(tt.rule)
		if err != nil {
			t.Fatalf("re: parse rule failed: %v", err)
		}
		got := r.RE()
		if got != tt.want {
			t.Fatalf("re: got=%v; want=%v", got, tt.want)
		}
		if _, err := regexp.Compile(got); err != nil {
			t.Fatalf("re: result does not compile: %v", err)
		}
	}
}

func TestLastContent(t *testing.T) {
	for _, tt := range []struct {
		rule string
		want *Content
	}{
		{
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo"; content:"bar";)`,
			want: &Content{Pattern: []byte("bar")},
		},
		{
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo"; content:"bar"; pcre:"/foo.*bar/iU"; content:"foo"; within:40; pcre:"/foo.*bar.*baz/iU";)`,
			want: &Content{
				Pattern: []byte("foo"),
				Options: []*ContentOption{
					{
						Name:  "within",
						Value: "40",
					},
				},
			},
		},
		{
			rule: `alert udp $HOME_NET any -> $EXTERNAL_NET any (sid:1337; msg:"foo";)`,
			want: nil,
		},
	} {
		r, err := ParseRule(tt.rule)
		if err != nil {
			t.Fatalf("re: parse rule failed: %v", err)
		}
		diff := pretty.Compare(r.LastContent(), tt.want)
		if diff != "" {
			t.Fatalf("diff (-got +want):\n%s", diff)
		}
	}
}

func TestDataPosString(t *testing.T) {
	for _, tt := range []struct {
		val  DataPos
		want string
	}{
		{
			val:  pktData,
			want: "pkt_data",
		},
		{
			val:  base64Data,
			want: "base64_data",
		},
		{
			val:  httpRequestLine,
			want: "http_request_line",
		},
		{
			val:  tlsCerts,
			want: "tls.certs",
		},
		{
			val:  tlsRandom,
			want: "tls.random",
		},
		{
			val:  httpRequestHeader,
			want: "http.request_header",
		},
		{
			val:  httpResponseHeader,
			want: "http.response_header",
		},
		{
			val:  fileMagic,
			want: "file.magic",
		},
		{
			val:  tcpHdr,
			want: "tcp.hdr",
		},
		{
			val:  udpHdr,
			want: "udp.hdr",
		},
		{
			val:  icmpv4Hdr,
			want: "icmpv4.hdr",
		},
		{
			val:  icmpv6Hdr,
			want: "icmpv6.hdr",
		},
		{
			val:  ipv4Hdr,
			want: "ipv4.hdr",
		},
		{
			val:  ipv6Hdr,
			want: "ipv6.hdr",
		},
		{
			val:  dceStubData,
			want: "dce_stub_data",
		},
	} {
		s := tt.val.String()
		if s != tt.want {
			t.Fatalf("String: got=%v; want=%v", s, tt.want)
		}
	}
}

func TestIsStickyBuffer(t *testing.T) {
	for _, tt := range []struct {
		buf  string
		want bool
	}{
		{
			buf:  "pkt_data",
			want: true,
		},
		{
			buf:  "foobarbaz",
			want: false,
		},
		{
			buf:  "http_request_line",
			want: true,
		},
		{
			buf:  "tls.certs",
			want: true,
		},
		{
			buf:  "tls.random",
			want: true,
		},
		{
			buf:  "http.request_header",
			want: true,
		},
		{
			buf:  "http.response_header",
			want: true,
		},
		{
			buf:  "file.magic",
			want: true,
		},
		{
			buf:  "tcp.hdr",
			want: true,
		},
		{
			buf:  "udp.hdr",
			want: true,
		},
		{
			buf:  "icmpv4.hdr",
			want: true,
		},
		{
			buf:  "icmpv6.hdr",
			want: true,
		},
		{
			buf:  "ipv4.hdr",
			want: true,
		},
		{
			buf:  "ipv6.hdr",
			want: true,
		},
		{
			buf:  "dce_stub_data",
			want: true,
		},
		// Keywords that take a value, not sticky buffers.
		{
			buf:  "tcp.flags",
			want: false,
		},
		{
			buf:  "snmp.pdu_type",
			want: false,
		},
		{
			buf:  "http2.frametype",
			want: false,
		},
	} {
		got := isStickyBuffer(tt.buf)
		if got != tt.want {
			t.Fatalf("got=%v; want=%v", got, tt.want)
		}
	}
}

func TestStickyBuffer(t *testing.T) {
	for _, tt := range []struct {
		s       string
		want    DataPos
		wantErr bool
	}{
		{
			s:       "pkt_data",
			want:    pktData,
			wantErr: false,
		},
		{
			s:       "foobarbaz",
			want:    pktData,
			wantErr: true,
		},
		{
			s:       "http_request_line",
			want:    httpRequestLine,
			wantErr: false,
		},
		{
			s:       "tls.certs",
			want:    tlsCerts,
			wantErr: false,
		},
		{
			s:       "tls.random",
			want:    tlsRandom,
			wantErr: false,
		},
		{
			s:       "http.request_header",
			want:    httpRequestHeader,
			wantErr: false,
		},
		{
			s:       "http.response_header",
			want:    httpResponseHeader,
			wantErr: false,
		},
		{
			s:       "file.magic",
			want:    fileMagic,
			wantErr: false,
		},
		{
			s:       "tcp.hdr",
			want:    tcpHdr,
			wantErr: false,
		},
		{
			s:       "udp.hdr",
			want:    udpHdr,
			wantErr: false,
		},
		{
			s:       "icmpv4.hdr",
			want:    icmpv4Hdr,
			wantErr: false,
		},
		{
			s:       "icmpv6.hdr",
			want:    icmpv6Hdr,
			wantErr: false,
		},
		{
			s:       "ipv4.hdr",
			want:    ipv4Hdr,
			wantErr: false,
		},
		{
			s:       "ipv6.hdr",
			want:    ipv6Hdr,
			wantErr: false,
		},
		{
			s:       "dce_stub_data",
			want:    dceStubData,
			wantErr: false,
		},
		// Keywords that take a value, not sticky buffers.
		{
			s:       "tcp.flags",
			want:    pktData,
			wantErr: true,
		},
		{
			s:       "snmp.pdu_type",
			want:    pktData,
			wantErr: true,
		},
		{
			s:       "http2.window",
			want:    pktData,
			wantErr: true,
		},
	} {
		got, gotErr := StickyBuffer(tt.s)
		if got != tt.want {
			t.Fatalf("got=%v; want=%v", got, tt.want)
		}
		if tt.wantErr != (gotErr != nil) {
			t.Fatalf("gotErr=%v; wantErr=%v", gotErr != nil, tt.wantErr)
		}

	}
}

func TestHasVar(t *testing.T) {
	for _, tt := range []struct {
		name string
		r    *Rule
		s    string
		want bool
	}{
		{
			name: "has var",
			r: &Rule{
				Matchers: []orderedMatcher{
					&ByteMatch{
						Variable: "foovar",
					},
				},
			},
			s:    "foovar",
			want: true,
		},
		{
			name: "has var",
			r: &Rule{
				Matchers: []orderedMatcher{
					&ByteMatch{
						Variable: "barvar",
					},
				},
			},
			s:    "foovar",
			want: false,
		},
		{
			name: "no byte matchers",
			r:    &Rule{},
			s:    "foovar",
			want: false,
		},
	} {
		got := tt.r.HasVar(tt.s)
		if got != tt.want {
			t.Fatalf("got=%v; want=%v", got, tt.want)
		}

	}
}

func TestInsertMatcher(t *testing.T) {
	for _, tt := range []struct {
		name    string
		input   *Rule
		matcher orderedMatcher
		pos     int
		want    *Rule
		wantErr bool
	}{
		{
			name: "basic test",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("bar"),
			},
			pos: 0,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("bar"),
					},
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "insert end",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("bar"),
			},
			pos: 1,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "insert middle",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("baz"),
			},
			pos: 1,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&Content{
						Pattern: []byte("baz"),
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "insert different type",
			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			matcher: &ByteMatch{
				Kind:     isDataAt,
				Negate:   true,
				NumBytes: "1",
			},
			pos: 1,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&ByteMatch{
						Kind:     isDataAt,
						Negate:   true,
						NumBytes: "1",
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "index too small",

			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("bar"),
			},
			pos: -1,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "index too large",

			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("bar"),
			},
			pos: 4,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "effectively append",

			input: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
				},
			},
			matcher: &Content{
				Pattern: []byte("bar"),
			},
			pos: 1,
			want: &Rule{
				Matchers: []orderedMatcher{
					&Content{
						Pattern: []byte("foo"),
					},
					&Content{
						Pattern: []byte("bar"),
					},
				},
			},
			wantErr: false,
		},
	} {
		gotErr := tt.input.InsertMatcher(tt.matcher, tt.pos)
		if tt.wantErr != (gotErr != nil) {
			t.Fatalf("gotErr=%v; wantErr=%v", gotErr != nil, tt.wantErr)
		}
		diff := pretty.Compare(tt.input, tt.want)
		if diff != "" {
			t.Fatalf("%s: diff (-got +want):\n%s", tt.name, diff)
		}
	}
}

func TestRuleGetSidMsg(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Rule
		want  string
	}{
		{
			name: "rule",
			input: Rule{
				SID:         1337,
				Description: "foo",
			},
			want: `1337 || foo`,
		},
		{
			name: "rule",
			input: Rule{
				SID:         1337,
				Description: "foo",
				References: []*Reference{
					{
						Type:  "url",
						Value: "www.google.com",
					},
				},
			},
			want: `1337 || foo || url,www.google.com`,
		},
		{
			name: "rule",
			input: Rule{
				SID:         1337,
				Description: "foo",
				References: []*Reference{
					{
						Type:  "url",
						Value: "www.google.com",
					},
					{
						Type:  "md5",
						Value: "2aee1c40199c7754da766e61452612cc",
					},
				},
			},
			want: `1337 || foo || url,www.google.com || md5,2aee1c40199c7754da766e61452612cc`,
		},
	} {
		got := tt.input.GetSidMsg()
		if got != tt.want {
			t.Fatalf("%s: got %v -- expected %v", tt.name, got, tt.want)
		}
	}
}

func TestDatasetAndDataRepString(t *testing.T) {
	r := Rule{
		Action:      "alert",
		Protocol:    "dns",
		Source:      Network{Nets: []string{"any"}, Ports: []string{"any"}},
		Destination: Network{Nets: []string{"any"}, Ports: []string{"any"}},
		Description: "dataset and datarep test",
		Matchers: []orderedMatcher{
			&Dataset{
				DataPosition: dnsQuery5,
				Transforms: []*Transform{
					{Name: "to_lowercase"},
				},
				Cmd:     "isset",
				Name:    "malware",
				Options: []string{"type string", "load datasets/malware.txt"},
			},
			&DataRep{
				DataPosition: dnsQuery5,
				Transforms: []*Transform{
					{Name: "to_lowercase"},
				},
				Name:     "bad_domains",
				Operator: ">",
				Value:    10,
				Options:  []string{"load bad_domains.rep", "type string"},
			},
		},
		SID:      12001201,
		Revision: 1,
	}
	want := `alert dns any any -> any any (msg:"dataset and datarep test"; dns.query; to_lowercase; dataset:isset,malware,type string,load datasets/malware.txt; datarep:bad_domains,>,10,load bad_domains.rep,type string; sid:12001201; rev:1;)`
	if got := r.String(); got != want {
		t.Errorf("r.String() = %q; want %q", got, want)
	}
	if len(r.Datasets()) != 1 {
		t.Errorf("len(r.Datasets()) = %d; want 1", len(r.Datasets()))
	}
	if len(r.DataReps()) != 1 {
		t.Errorf("len(r.DataReps()) = %d; want 1", len(r.DataReps()))
	}
}

func TestStickyPosString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input stickyPos
		want  string
	}{
		{
			name:  "standard_sticky_buffer",
			input: stickyPos{pos: httpURI},
			want:  "http.uri;",
		},
		{
			name:  "frame_sticky_buffer",
			input: stickyPos{pos: framePos, frameName: "dns.pdu"},
			want:  "frame:dns.pdu;",
		},
		{
			name:  "directional_sticky_buffer",
			input: stickyPos{pos: httpContentType5, direction: "to_server"},
			want:  "http.content_type:to_server;",
		},
		{
			name:  "frame_with_direction",
			input: stickyPos{pos: framePos, frameName: "smtp.data", direction: "to_client"},
			want:  "frame:smtp.data:to_client;",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestTransformString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Transform
		want  string
	}{
		{
			name:  "bare_transform",
			input: Transform{Name: "gunzip"},
			want:  "gunzip;",
		},
		{
			name:  "parameterized_transform",
			input: Transform{Name: "gunzip", Value: "max-size 1024"},
			want:  "gunzip:max-size 1024;",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestTransformsString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Transforms
		want  string
	}{
		{
			name:  "empty",
			input: nil,
			want:  "",
		},
		{
			name: "single_transform",
			input: Transforms{
				{Name: "to_lowercase"},
			},
			want: "to_lowercase;",
		},
		{
			name: "multiple_transforms",
			input: Transforms{
				{Name: "to_lowercase"},
				{Name: "gunzip", Value: "max-size 1024"},
			},
			want: "to_lowercase; gunzip:max-size 1024;",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestMatchersString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Matchers
		want  string
	}{
		{
			name:  "empty",
			input: nil,
			want:  "",
		},
		{
			name: "default_pkt_data",
			input: Matchers{
				&Content{
					Pattern: []byte("foo"),
				},
			},
			want: `content:"foo";`,
		},
		{
			name: "sticky_buffer_with_transforms_and_multiple_matchers",
			input: Matchers{
				&Content{
					DataPosition: fileData5,
					Transforms: Transforms{
						{Name: "gunzip", Value: "max-size 1024"},
					},
					Pattern: []byte("MZ"),
				},
				&LenMatch{
					DataPosition: fileData5,
					Transforms: Transforms{
						{Name: "gunzip", Value: "max-size 1024"},
					},
					Kind:     bSize,
					Operator: ">",
					Num:      64,
				},
			},
			want: `file.data; gunzip:max-size 1024; content:"MZ"; bsize:>64;`,
		},
		{
			name: "same_sticky_buffer_with_different_transforms",
			input: Matchers{
				&Content{
					DataPosition: httpURI,
					Pattern:      []byte("/A"),
				},
				&Content{
					DataPosition: httpURI,
					Transforms: Transforms{
						{Name: "to_lowercase"},
					},
					Pattern: []byte("/admin"),
				},
				&LenMatch{
					DataPosition: httpURI,
					Transforms: Transforms{
						{Name: "to_lowercase"},
					},
					Kind:     bSize,
					Operator: ">",
					Num:      6,
				},
				&Content{
					DataPosition: httpURI,
					Pattern:      []byte("/X"),
				},
			},
			want: `http.uri; content:"/A"; to_lowercase; content:"/admin"; bsize:>6; http.uri; content:"/X";`,
		},
		{
			name: "same_sticky_buffer_with_chained_transforms",
			input: Matchers{
				&Content{
					DataPosition: httpURI,
					Transforms: Transforms{
						{Name: "to_lowercase"},
					},
					Pattern: []byte("/a"),
				},
				&Content{
					DataPosition: httpURI,
					Transforms: Transforms{
						{Name: "to_lowercase"},
						{Name: "url_decode"},
					},
					Pattern: []byte("/b"),
				},
			},
			want: `http.uri; to_lowercase; content:"/a"; url_decode; content:"/b";`,
		},
		{
			name: "multi_buffer_selected_again",
			input: Matchers{
				&Content{
					DataPosition: httpRequestHeader,
					Transforms: Transforms{
						{Name: "header_lowercase"},
					},
					Pattern: []byte("x-config: END"),
				},
				&LenMatch{
					DataPosition: httpRequestHeader,
					Transforms: Transforms{
						{Name: "header_lowercase"},
					},
					Kind: bSize,
					Num:  13,
				},
				&Content{
					DataPosition: httpRequestHeader,
					DataInstance: 1,
					Transforms: Transforms{
						{Name: "header_lowercase"},
					},
					Pattern: []byte("x-id: "),
				},
			},
			want: `http.request_header; header_lowercase; content:"x-config|3A| END"; bsize:13; http.request_header; header_lowercase; content:"x-id|3A| ";`,
		},
		{
			name: "entropy_in_reselected_multi_buffer",
			input: Matchers{
				&Content{
					DataPosition: fileData,
					Pattern:      []byte("a"),
				},
				&Entropy{
					DataPosition: fileData,
					DataInstance: 1,
					Operator:     ">",
					Value:        5,
				},
				&Content{
					DataPosition: fileData,
					DataInstance: 1,
					Pattern:      []byte("b"),
				},
			},
			want: `file_data; content:"a"; file_data; entropy:value > 5; content:"b";`,
		},
		{
			name: "directional_sticky_buffers_switching_direction",
			input: Matchers{
				&Content{
					DataPosition:  httpContentType5,
					DataDirection: "to_server",
					Pattern:       []byte("json"),
				},
				&Content{
					DataPosition:  httpContentType5,
					DataDirection: "to_client",
					Pattern:       []byte("xml"),
				},
			},
			want: `http.content_type:to_server; content:"json"; http.content_type:to_client; content:"xml";`,
		},
		{
			name: "multiple_frames",
			input: Matchers{
				&Content{
					DataPosition: framePos,
					FrameName:    "smtp.command_line",
					Pattern:      []byte("MAIL FROM"),
				},
				&PCRE{
					DataPosition: framePos,
					FrameName:    "smtp.response_line",
					Pattern:      []byte("^250 "),
				},
			},
			want: `frame:smtp.command_line; content:"MAIL FROM"; frame:smtp.response_line; pcre:"/^250 /";`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestFilestoreString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input *Filestore
		want  string
	}{
		{
			name:  "nil",
			input: nil,
			want:  "",
		},
		{
			name:  "bare",
			input: &Filestore{},
			want:  "filestore;",
		},
		{
			name:  "direction only",
			input: &Filestore{Direction: "request"},
			want:  "filestore:request;",
		},
		{
			name:  "direction and scope",
			input: &Filestore{Direction: "both", Scope: "ssn"},
			want:  "filestore:both,ssn;",
		},
		{
			// Suricata reads the scope as the second argument, so it cannot be
			// expressed without a direction. Drop it rather than emit a rule
			// that will not parse.
			name:  "scope without direction",
			input: &Filestore{Scope: "ssn"},
			want:  "filestore;",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestAbsentString(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input Absent
		want  string
	}{
		{
			name:  "bare_absent",
			input: Absent{},
			want:  "absent;",
		},
		{
			name:  "absent_or_else",
			input: Absent{OrElse: true},
			want:  "absent:or_else;",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.input.String(); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

// Transforms must stay on the buffer when its first matcher is a byte or
// length matcher, otherwise Rule.String drops them or moves them after a
// match keyword.
func TestRuleStringTransformsBeforeByteAndLenMatchers(t *testing.T) {
	for _, tt := range []struct {
		name string
		rule string
	}{
		{
			name: "bsize after transform",
			rule: `alert http any any -> any any (msg:"bsize"; http.uri; strip_whitespace; bsize:5; sid:1; rev:1;)`,
		},
		{
			name: "byte_test after transform",
			rule: `alert http any any -> any any (msg:"byte_test"; http.request_body; from_base64; byte_test:1,=,0x41,0; sid:1; rev:1;)`,
		},
		{
			name: "isdataat after transform",
			rule: `alert http any any -> any any (msg:"isdataat"; http.uri; url_decode; isdataat:!20; sid:1; rev:1;)`,
		},
		{
			name: "bsize after transform then content",
			rule: `alert http any any -> any any (msg:"bsize content"; http.uri; url_decode; bsize:5; content:"/a b"; sid:1; rev:1;)`,
		},
		{
			name: "transform added after a content, then bsize",
			rule: `alert http any any -> any any (msg:"content bsize"; http.uri; content:"a"; url_decode; bsize:5; sid:1; rev:1;)`,
		},
		{
			name: "buffer selected again before bsize",
			rule: `alert http any any -> any any (msg:"reselect"; http.uri; to_lowercase; content:"a"; http.uri; bsize:5; sid:1; rev:1;)`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ParseRule(tt.rule)
			if err != nil {
				t.Fatalf("%s: ParseRule: %v", tt.name, err)
			}
			if got := r.String(); got != tt.rule {
				t.Errorf("%s: got %v; expected %v", tt.name, got, tt.rule)
			}
		})
	}
}
