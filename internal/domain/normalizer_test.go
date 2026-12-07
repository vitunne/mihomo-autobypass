package domain

import "testing"

func TestNormalizeHost(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://Sub.Example.COM:8443/path?a=1", "sub.example.com", true},
		{"example.com.", "example.com", true},
		{"+.discord.com", "discord.com", true},
		{"*.cdn.cloudflare.net", "cdn.cloudflare.net", true},
		{"api.github.com:443", "api.github.com", true},
		{"192.168.1.1:443", "", false},
		{"[2001:db8::1]:443", "", false},
		{"localhost", "", false},
		{"-bad.example.com", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := NormalizeHost(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeHost(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRootDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"cdn.discordapp.com", "discordapp.com"},
		{"www.bbc.co.uk", "bbc.co.uk"},
		{"news.mail.spb.ru", "mail.spb.ru"},
		{"myproject.github.io", "myproject.github.io"},
		{"sub.myproject.pages.dev", "myproject.pages.dev"},
		{"d12345.cloudfront.net", "d12345.cloudfront.net"},
		{"media.b-cdn.net", "media.b-cdn.net"},
		{"app-lb-123.us-east-1.elb.amazonaws.com", "app-lb-123.us-east-1.elb.amazonaws.com"},
		{"example.com", "example.com"},
	}

	for _, tc := range cases {
		if got := RootDomain(tc.in); got != tc.want {
			t.Errorf("RootDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMatchesSuffix(t *testing.T) {
	patterns := []string{".local", ".keenetic.net", "captive.apple.com"}
	if !MatchesSuffix("router.keenetic.net", patterns) {
		t.Fatal("expected router.keenetic.net to match")
	}
	if MatchesSuffix("mykeenetic.net", patterns) {
		t.Fatal("did not expect mykeenetic.net to match .keenetic.net")
	}
	if !MatchesSuffix("captive.apple.com", patterns) {
		t.Fatal("expected captive.apple.com to match")
	}
}

func TestFormatRuleEntry(t *testing.T) {
	if got := FormatRuleEntry("Example.COM."); got != "+.example.com" {
		t.Fatalf("got %q, want +.example.com", got)
	}
}
