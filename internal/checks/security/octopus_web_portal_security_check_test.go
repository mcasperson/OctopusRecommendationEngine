package security

import (
	"encoding/json"
	"strings"
	"testing"
)

// secureWebPortal matches the Octopus defaults, plus HSTS turned on.
func secureWebPortal() webPortalSecurity {
	return webPortalSecurity{
		CorsWhitelist:                      "",
		ReferrerPolicy:                     "no-referrer",
		ContentSecurityPolicyEnabled:       true,
		HttpStrictTransportSecurityEnabled: true,
		HttpStrictTransportSecurityMaxAge:  31556926,
		XOptions:                           webPortalXFrame{XFrameOptions: "SameOrigin"},
	}
}

func TestEvaluateWebPortalSecurity(t *testing.T) {
	for _, tc := range []struct {
		name           string
		change         func(s *webPortalSecurity)
		isHttps        bool
		hstsHeaderSeen bool
		// Each expected finding is identified by a fragment of its message
		expected []string
	}{
		{
			name:    "secure settings",
			change:  func(s *webPortalSecurity) {},
			isHttps: true,
		},
		{
			name:     "CORS allows all origins",
			change:   func(s *webPortalSecurity) { s.CorsWhitelist = "*" },
			isHttps:  true,
			expected: []string{"CORS allows all origins"},
		},
		{
			name:     "CORS wildcard within a list",
			change:   func(s *webPortalSecurity) { s.CorsWhitelist = "https://a.example.com, * ,https://b.example.com" },
			isHttps:  true,
			expected: []string{"CORS allows all origins"},
		},
		{
			name:    "CORS with specific origins",
			change:  func(s *webPortalSecurity) { s.CorsWhitelist = "https://a.example.com,https://*.example.com" },
			isHttps: true,
		},
		{
			name: "framing allowed from any site",
			change: func(s *webPortalSecurity) {
				s.XOptions = webPortalXFrame{XFrameOptions: "None", XFrameOptionAllowFrom: "*"}
			},
			isHttps:  true,
			expected: []string{"Framing is allowed from any site"},
		},
		{
			// Octopus sends "deny" when allow-from is empty, so this is safe
			name:    "X-Frame-Options None with no allow-from",
			change:  func(s *webPortalSecurity) { s.XOptions = webPortalXFrame{XFrameOptions: "None"} },
			isHttps: true,
		},
		{
			name: "X-Frame-Options None with a specific allow-from",
			change: func(s *webPortalSecurity) {
				s.XOptions = webPortalXFrame{XFrameOptions: "None", XFrameOptionAllowFrom: "https://portal.example.com"}
			},
			isHttps: true,
		},
		{
			// The allow-from value is ignored when X-Frame-Options is not None
			name: "X-Frame-Options Deny with a wildcard allow-from",
			change: func(s *webPortalSecurity) {
				s.XOptions = webPortalXFrame{XFrameOptions: "Deny", XFrameOptionAllowFrom: "*"}
			},
			isHttps: true,
		},
		{
			name:     "CSP turned off",
			change:   func(s *webPortalSecurity) { s.ContentSecurityPolicyEnabled = false },
			isHttps:  true,
			expected: []string{"Content-Security-Policy header is turned off"},
		},
		{
			name:     "HSTS turned off",
			change:   func(s *webPortalSecurity) { s.HttpStrictTransportSecurityEnabled = false },
			isHttps:  true,
			expected: []string{"(HSTS) header is turned off"},
		},
		{
			name:           "HSTS turned off but added in front of Octopus",
			change:         func(s *webPortalSecurity) { s.HttpStrictTransportSecurityEnabled = false },
			isHttps:        true,
			hstsHeaderSeen: true,
		},
		{
			// HSTS only applies to HTTPS, so there is nothing to report about it
			name:    "HSTS turned off over HTTP",
			change:  func(s *webPortalSecurity) { s.HttpStrictTransportSecurityEnabled = false },
			isHttps: false,
		},
		{
			name:     "HSTS max-age too short",
			change:   func(s *webPortalSecurity) { s.HttpStrictTransportSecurityMaxAge = 86400 },
			isHttps:  true,
			expected: []string{"HSTS max-age is 86400 seconds"},
		},
		{
			name:    "HSTS max-age of exactly six months",
			change:  func(s *webPortalSecurity) { s.HttpStrictTransportSecurityMaxAge = minimumHstsMaxAgeSeconds },
			isHttps: true,
		},
		{
			name:     "referrer policy unsafe-url",
			change:   func(s *webPortalSecurity) { s.ReferrerPolicy = "unsafe-url" },
			isHttps:  true,
			expected: []string{"Referrer-Policy is \"unsafe-url\""},
		},
		{
			name:     "referrer policy no-referrer-when-downgrade",
			change:   func(s *webPortalSecurity) { s.ReferrerPolicy = "No-Referrer-When-Downgrade" },
			isHttps:  true,
			expected: []string{"Referrer-Policy is \"No-Referrer-When-Downgrade\""},
		},
		{
			// No header means browsers use their default, strict-origin-when-cross-origin
			name:    "referrer policy empty",
			change:  func(s *webPortalSecurity) { s.ReferrerPolicy = "" },
			isHttps: true,
		},
		{
			name: "several problems",
			change: func(s *webPortalSecurity) {
				s.CorsWhitelist = "*"
				s.HttpStrictTransportSecurityEnabled = false
			},
			isHttps:  true,
			expected: []string{"CORS allows all origins", "(HSTS) header is turned off"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			security := secureWebPortal()
			tc.change(&security)

			findings := evaluateWebPortalSecurity(security, tc.isHttps, tc.hstsHeaderSeen)

			if len(findings) != len(tc.expected) {
				t.Fatalf("expected %d findings, got %d: %v", len(tc.expected), len(findings), findings)
			}

			for i, expected := range tc.expected {
				if !strings.Contains(findings[i].Details, expected) {
					t.Fatalf("expected finding %d to contain %q, got %q", i, expected, findings[i].Details)
				}
				if findings[i].SourceID != webPortalSourceID || findings[i].Type == "" {
					t.Fatalf("expected finding %d to have the web portal source ID and a type, got %+v", i, findings[i])
				}
			}
		})
	}
}

// TestWebPortalConfigValuesDecoding checks the field names against a response shaped like the Octopus Server's
// WebPortalConfigResource.
func TestWebPortalConfigValuesDecoding(t *testing.T) {
	response := `{
		"Id": "webportal",
		"Security": {
			"CorsWhitelist": "*",
			"ReferrerPolicy": "unsafe-url",
			"ContentSecurityPolicyEnabled": false,
			"HttpStrictTransportSecurityEnabled": true,
			"HttpStrictTransportSecurityMaxAge": 3600,
			"XOptions": {
				"XFrameOptionAllowFrom": "*",
				"XFrameOptions": "None"
			}
		},
		"Logging": {
			"TrustedProxies": []
		}
	}`

	var values webPortalConfigValues
	if err := json.Unmarshal([]byte(response), &values); err != nil {
		t.Fatal(err)
	}

	expected := webPortalSecurity{
		CorsWhitelist:                      "*",
		ReferrerPolicy:                     "unsafe-url",
		ContentSecurityPolicyEnabled:       false,
		HttpStrictTransportSecurityEnabled: true,
		HttpStrictTransportSecurityMaxAge:  3600,
		XOptions:                           webPortalXFrame{XFrameOptionAllowFrom: "*", XFrameOptions: "None"},
	}

	if values.Security != expected {
		t.Fatalf("expected %+v, got %+v", expected, values.Security)
	}
}
