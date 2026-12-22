/* Copyright 2026 Google Inc.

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
	"strings"
	"testing"
)

func TestRuleScanner(t *testing.T) {
	input := `# Header comment
# $Id: rules.rules,v 1.1 2026/08/07 00:00:00 ids Exp $

alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"single line rule"; sid:1001; rev:1;)

# Section comment
alert udp $HOME_NET any -> $EXTERNAL_NET any \
    (msg:"multi-line rule with continuations"; \
    content:"evil"; \
    sid:1002; rev:2;)

#alert tcp any any -> any any \
#    (msg:"disabled multi-line rule"; \
#    content:"badness"; \
#    sid:1003; rev:3;)

# Trailing comments
`
	scanner := NewRuleScanner(strings.NewReader(input))

	// Rule 1
	if !scanner.Scan() {
		t.Fatalf("expected rule 1, got EOF/err: %v", scanner.Err())
	}
	r1 := scanner.Rule()
	if r1.SID != 1001 || r1.Description != "single line rule" || r1.Disabled {
		t.Errorf("rule 1 mismatch: %#v", r1)
	}
	if scanner.LineNumber() != 4 {
		t.Errorf("rule 1 LineNumber: got %d, expected 4", scanner.LineNumber())
	}
	wantRaw1 := `alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"single line rule"; sid:1001; rev:1;)`
	if scanner.Raw() != wantRaw1 {
		t.Errorf("rule 1 Raw:\ngot:  %q\nwant: %q", scanner.Raw(), wantRaw1)
	}

	// Rule 2
	if !scanner.Scan() {
		t.Fatalf("expected rule 2, got EOF/err: %v", scanner.Err())
	}
	r2 := scanner.Rule()
	if r2.SID != 1002 || r2.Description != "multi-line rule with continuations" || r2.Disabled {
		t.Errorf("rule 2 mismatch: %#v", r2)
	}
	if scanner.LineNumber() != 7 {
		t.Errorf("rule 2 LineNumber: got %d, expected 7", scanner.LineNumber())
	}
	wantRaw2 := `alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"multi-line rule with continuations"; content:"evil"; sid:1002; rev:2;)`
	if scanner.Raw() != wantRaw2 {
		t.Errorf("rule 2 Raw:\ngot:  %q\nwant: %q", scanner.Raw(), wantRaw2)
	}

	// Rule 3 (Disabled)
	if !scanner.Scan() {
		t.Fatalf("expected rule 3, got EOF/err: %v", scanner.Err())
	}
	r3 := scanner.Rule()
	if r3.SID != 1003 || r3.Description != "disabled multi-line rule" || !r3.Disabled {
		t.Errorf("rule 3 mismatch: %#v", r3)
	}
	if scanner.LineNumber() != 12 {
		t.Errorf("rule 3 LineNumber: got %d, expected 12", scanner.LineNumber())
	}
	wantRaw3 := `#alert tcp any any -> any any (msg:"disabled multi-line rule"; content:"badness"; sid:1003; rev:3;)`
	if scanner.Raw() != wantRaw3 {
		t.Errorf("rule 3 Raw:\ngot:  %q\nwant: %q", scanner.Raw(), wantRaw3)
	}

	// EOF
	if scanner.Scan() {
		t.Fatalf("expected EOF, got extra rule: %#v", scanner.Rule())
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("unexpected scanner error: %v", err)
	}
}

func TestRuleScannerError(t *testing.T) {
	input := `# Comment
alert tcp any any -> any any (msg:"broken rule"; sid:not_a_number; rev:1;)
`
	scanner := NewRuleScanner(strings.NewReader(input))
	if scanner.Scan() {
		t.Fatalf("expected scan to fail on broken rule, got rule: %#v", scanner.Rule())
	}
	if err := scanner.Err(); err == nil {
		t.Fatal("expected error for broken rule, got nil")
	} else if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("expected error message to mention line 2, got: %v", err)
	}
}

func TestRuleScannerIncludeComments(t *testing.T) {
	input := `# Header comment

alert tcp any any -> any any (msg:"test"; sid:1; rev:1;)

# Footer comment
`
	scanner := NewRuleScanner(strings.NewReader(input))
	scanner.IncludeComments = true

	// Item 1: # Header comment
	if !scanner.Scan() {
		t.Fatalf("expected item 1, got error: %v", scanner.Err())
	}
	if scanner.Rule() != nil || scanner.Raw() != "# Header comment" || scanner.LineNumber() != 1 {
		t.Errorf("item 1 mismatch: rule=%v, raw=%q, line=%d", scanner.Rule(), scanner.Raw(), scanner.LineNumber())
	}

	// Item 2: Blank line
	if !scanner.Scan() {
		t.Fatalf("expected item 2, got error: %v", scanner.Err())
	}
	if scanner.Rule() != nil || scanner.Raw() != "" || scanner.LineNumber() != 2 {
		t.Errorf("item 2 mismatch: rule=%v, raw=%q, line=%d", scanner.Rule(), scanner.Raw(), scanner.LineNumber())
	}

	// Item 3: Rule
	if !scanner.Scan() {
		t.Fatalf("expected item 3, got error: %v", scanner.Err())
	}
	if scanner.Rule() == nil || scanner.Rule().SID != 1 || scanner.LineNumber() != 3 {
		t.Errorf("item 3 mismatch: rule=%v, raw=%q, line=%d", scanner.Rule(), scanner.Raw(), scanner.LineNumber())
	}

	// Item 4: Blank line
	if !scanner.Scan() {
		t.Fatalf("expected item 4, got error: %v", scanner.Err())
	}
	if scanner.Rule() != nil || scanner.Raw() != "" || scanner.LineNumber() != 4 {
		t.Errorf("item 4 mismatch: rule=%v, raw=%q, line=%d", scanner.Rule(), scanner.Raw(), scanner.LineNumber())
	}

	// Item 5: # Footer comment
	if !scanner.Scan() {
		t.Fatalf("expected item 5, got error: %v", scanner.Err())
	}
	if scanner.Rule() != nil || scanner.Raw() != "# Footer comment" || scanner.LineNumber() != 5 {
		t.Errorf("item 5 mismatch: rule=%v, raw=%q, line=%d", scanner.Rule(), scanner.Raw(), scanner.LineNumber())
	}

	// EOF
	if scanner.Scan() {
		t.Errorf("expected EOF, got extra item: rule=%v, raw=%q", scanner.Rule(), scanner.Raw())
	}
}

func TestRuleScannerSuricataActions(t *testing.T) {
	input := `rejectsrc tcp any any -> any any (msg:"rejectsrc"; sid:1; rev:1;)
rejectdst tcp any any -> any any (msg:"rejectdst"; sid:2; rev:1;)
rejectboth tcp any any -> any any (msg:"rejectboth"; sid:3; rev:1;)
config dns any any -> any any (msg:"config"; sid:4; rev:1;)
`
	rules, err := ParseRules(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 4 {
		t.Fatalf("got %d rules, expected 4", len(rules))
	}
	for i, want := range []string{"rejectsrc", "rejectdst", "rejectboth", "config"} {
		if rules[i].Action != want || rules[i].SID != i+1 {
			t.Errorf("rule %d: got action %q sid %d, expected %q sid %d", i, rules[i].Action, rules[i].SID, want, i+1)
		}
	}
}

func TestRuleScannerCommentedNonRule(t *testing.T) {
	rule := `alert tcp any any -> any any (msg:"test"; sid:1; rev:1;)`
	for _, tt := range []struct {
		name     string
		comment  string
		wantLine int
	}{
		{
			name:     "prose that starts like a rule",
			comment:  "# drop tcp traffic to the hosts listed below",
			wantLine: 2,
		},
		{
			name:     "disabled rule that does not parse",
			comment:  `#alert tcp any any -> any any (msg:"old"; sid:not_a_number; rev:1;)`,
			wantLine: 2,
		},
		{
			name:     "disabled multi-line rule that does not parse",
			comment:  "#alert tcp any any -> any any \\\n#    (msg:\"old\"; \\\n#    sid:not_a_number; rev:1;)",
			wantLine: 4,
		},
		{
			name:     "prose that ends in a backslash",
			comment:  "# drop tcp traffic to \\\n# the hosts listed below \\\n",
			wantLine: 4,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.comment + "\n" + rule + "\n" + tt.comment
			scanner := NewRuleScanner(strings.NewReader(input))
			if !scanner.Scan() {
				t.Fatalf("expected a rule, got EOF/err: %v", scanner.Err())
			}
			if scanner.Rule().SID != 1 || scanner.LineNumber() != tt.wantLine {
				t.Errorf("got SID %d on line %d, expected SID 1 on line %d", scanner.Rule().SID, scanner.LineNumber(), tt.wantLine)
			}
			if scanner.Scan() {
				t.Errorf("expected EOF, got extra rule: %#v", scanner.Rule())
			}
			if err := scanner.Err(); err != nil {
				t.Errorf("unexpected scanner error: %v", err)
			}

			var got strings.Builder
			if err := Format(strings.NewReader(input), &got); err != nil {
				t.Fatalf("Format: %v", err)
			}
			if want := strings.TrimSuffix(input, "\n") + "\n"; got.String() != want {
				t.Errorf("Format:\ngot:  %q\nwant: %q", got.String(), want)
			}
		})
	}
}

func TestRuleScannerErrorPartlyCommented(t *testing.T) {
	// Only the first line is commented out, so the active rule must not be skipped silently.
	input := "# drop tcp traffic to these hosts \\\nalert tcp any any -> any any (msg:\"test\"; sid:1; rev:1;)\n"
	scanner := NewRuleScanner(strings.NewReader(input))
	if scanner.Scan() {
		t.Fatalf("expected scan to fail, got rule: %#v", scanner.Rule())
	}
	if scanner.Err() == nil {
		t.Error("expected error, got nil")
	}
}
