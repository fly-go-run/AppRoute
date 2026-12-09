package ruleset

import "testing"

// Reading one line of a Shadowrocket / Surge list.
func TestClassifyListLine(t *testing.T) {
	cases := []struct {
		line    string
		outcome listOutcome
		entry   string
		policy  string
		dropped bool
	}{
		{"DOMAIN-SUFFIX,example.com", listKept, "DOMAIN-SUFFIX,example.com", "", false},
		{"  domain , a.example.com , Proxy ", listKept, "DOMAIN,a.example.com", "PROXY", false},
		{"IP-CIDR,10.0.0.0/8,no-resolve", listKept, "IP-CIDR,10.0.0.0/8,no-resolve", "", false},
		{"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", listKept, "IP-CIDR,10.0.0.0/8,no-resolve", "DIRECT", false},
		{"IP-CIDR6,2001:db8::/32,REJECT", listKept, "IP-CIDR6,2001:db8::/32", "REJECT", false},
		{"DOMAIN-KEYWORD,ads,REJECT,extended-matching", listKept, "DOMAIN-KEYWORD,ads", "REJECT", true},
		{"DOMAIN-SUFFIX,example.com,Proxy,update-interval=3600", listKept, "DOMAIN-SUFFIX,example.com", "PROXY", true},
		{"DEST-PORT,853,REJECT", listKept, "DST-PORT,853", "REJECT", false},
		{"PROCESS-NAME,curl", listKept, "PROCESS-NAME,curl", "", false},
		{"DOMAIN,a.example.com,Proxy,pre-matching,extra", listKept, "DOMAIN,a.example.com", "PROXY", true},
		{"SRC-IP-CIDR,192.168.1.0/24", listNotMeaningful, "", "", false},
		{"SRC-PORT,1234", listNotMeaningful, "", "", false},
		{"USER-AGENT,Foo*", listUnsupported, "", "", false},
		{"URL-REGEX,^https://a", listUnsupported, "", "", false},
		{"GEOIP,CN,DIRECT", listUnsupported, "", "", false},
		{"IP-ASN,13335", listUnsupported, "", "", false},
		{"AND,((DOMAIN,a.com),(DST-PORT,80)),REJECT", listUnsupported, "", "", false},
		{"DOMAIN,", listUnsupported, "", "", false},
		{"# comment", listComment, "", "", false},
		{"; comment", listComment, "", "", false},
		{"// comment", listComment, "", "", false},
		{"   ", listComment, "", "", false},
	}
	for _, c := range cases {
		got := classifyListLine(c.line)
		if got.outcome != c.outcome || got.entry != c.entry || got.policy != c.policy || got.optionsDropped != c.dropped {
			t.Errorf("%q = %+v, want outcome %d entry %q policy %q dropped %v", c.line, got, c.outcome, c.entry, c.policy, c.dropped)
		}
	}
}
