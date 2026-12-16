package security

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintWebPortalSecurity = "OctoLintWebPortalSecurity"

// minimumHstsMaxAgeSeconds is the shortest HSTS max-age that is not reported: six months. Octopus defaults to one year.
const minimumHstsMaxAgeSeconds = 15768000

// webPortalConfigValues is the subset of the /api/configuration/webportal/values response this check reads.
// See WebPortalConfigurationSettingsProvider.MapToResource in the Octopus Server source.
type webPortalConfigValues struct {
	Security webPortalSecurity `json:"Security"`
}

type webPortalSecurity struct {
	CorsWhitelist                      string          `json:"CorsWhitelist"`
	ReferrerPolicy                     string          `json:"ReferrerPolicy"`
	ContentSecurityPolicyEnabled       bool            `json:"ContentSecurityPolicyEnabled"`
	HttpStrictTransportSecurityEnabled bool            `json:"HttpStrictTransportSecurityEnabled"`
	HttpStrictTransportSecurityMaxAge  int64           `json:"HttpStrictTransportSecurityMaxAge"`
	XOptions                           webPortalXFrame `json:"XOptions"`
}

type webPortalXFrame struct {
	XFrameOptionAllowFrom string `json:"XFrameOptionAllowFrom"`
	XFrameOptions         string `json:"XFrameOptions"`
}

// webPortalFinding is one problem with the web portal settings, and its severity.
type webPortalFinding struct {
	severity int
	finding  checks.OctopusCheckFinding
}

// webPortalSourceID is the ID of the web portal configuration section, used as the source of every finding.
const webPortalSourceID = "webportal"

func newWebPortalFinding(severity int, findingType string, value string, details string) webPortalFinding {
	return webPortalFinding{
		severity: severity,
		finding: checks.OctopusCheckFinding{
			SourceID:          webPortalSourceID,
			SourceDescription: "Web portal settings",
			Type:              findingType,
			Value:             value,
			Details:           details,
		},
	}
}

// OctopusWebPortalSecurityCheck reports web portal settings that weaken the browser protections Octopus sends in
// its response headers. These are server-wide settings, so the API key needs permission to view the server
// configuration.
type OctopusWebPortalSecurityCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusWebPortalSecurityCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusWebPortalSecurityCheck {
	return OctopusWebPortalSecurityCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusWebPortalSecurityCheck) Id() string {
	return OctoLintWebPortalSecurity
}

func (o OctopusWebPortalSecurityCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	values, err := newclient.Get[webPortalConfigValues](o.client.HttpSession(), o.client.HttpSession().BaseURL.String()+"/api/configuration/webportal/values")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	isHttps := o.client.HttpSession().BaseURL != nil && strings.EqualFold(o.client.HttpSession().BaseURL.Scheme, "https")

	// Only look at the real response headers when Octopus isn't configured to send HSTS itself
	hstsHeaderSeen := false
	if isHttps && !values.Security.HttpStrictTransportSecurityEnabled {
		hstsHeaderSeen = o.hstsHeaderSeen()
	}

	findings := evaluateWebPortalSecurity(values.Security, isHttps, hstsHeaderSeen)

	if len(findings) == 0 {
		return checks.NewOctopusCheckResultImpl(
			"The web portal security headers are configured securely",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	severity := checks.Info
	results := []checks.OctopusCheckFinding{}
	for _, f := range findings {
		severity = max(severity, f.severity)
		results = append(results, f.finding)
	}
	checks.SortFindings(results)

	return checks.NewOctopusCheckResultWithFindings(
		"The following web portal settings weaken browser protections. Change them under Configuration > Settings > Web Portal",
		results,
		o.Id(),
		"",
		severity,
		checks.Security), nil
}

// hstsHeaderSeen reports whether an API response carries a Strict-Transport-Security header. Octopus Cloud and
// reverse proxies can add the header even when the Octopus setting is off. Any error is treated as not seen.
func (o OctopusWebPortalSecurityCheck) hstsHeaderSeen() bool {
	req, err := http.NewRequest(http.MethodGet, o.client.HttpSession().BaseURL.String()+"/api", nil)
	if err != nil {
		return false
	}

	resp, err := o.client.HttpSession().DoRawRequest(req)
	if err != nil {
		zap.L().Debug("Failed to read the response headers in check "+o.Id(), zap.Error(err))
		return false
	}
	defer resp.Body.Close()

	return resp.Header.Get("Strict-Transport-Security") != ""
}

// evaluateWebPortalSecurity returns the problems with the web portal settings. isHttps is whether Octopus is reached
// over HTTPS, and hstsHeaderSeen is whether an HSTS header was found on a real response.
func evaluateWebPortalSecurity(security webPortalSecurity, isHttps bool, hstsHeaderSeen bool) []webPortalFinding {
	findings := []webPortalFinding{}

	for _, origin := range strings.Split(security.CorsWhitelist, ",") {
		if strings.TrimSpace(origin) == "*" {
			findings = append(findings, newWebPortalFinding(checks.Warning, "cors-allows-all-origins", security.CorsWhitelist,
				"CORS allows all origins (\"*\"), so any website can make API requests from a signed in user's browser and read the responses. List the specific origins that need access, or leave it empty to turn CORS off."))
			break
		}
	}

	// With XFrameOptions set to None, Octopus falls back to XFrameOptionAllowFrom. A value of "*" means no
	// X-Frame-Options header is sent and the CSP frame-ancestors directive is "*" (see XFrameOptions.cs in the
	// Octopus Server source). Any other combination results in a restrictive header.
	if strings.EqualFold(strings.TrimSpace(security.XOptions.XFrameOptions), "None") &&
		strings.TrimSpace(security.XOptions.XFrameOptionAllowFrom) == "*" {
		findings = append(findings, newWebPortalFinding(checks.Warning, "framing-allowed-from-any-site", security.XOptions.XFrameOptionAllowFrom,
			"Framing is allowed from any site (X-Frame-Options \"None\" with allow-from \"*\"), so the portal can be embedded in another page for clickjacking. Set X-Frame-Options to SameOrigin or Deny."))
	}

	if !security.ContentSecurityPolicyEnabled {
		findings = append(findings, newWebPortalFinding(checks.Warning, "csp-disabled", "",
			"The Content-Security-Policy header is turned off, removing a defense against cross-site scripting. It is on by default, but servers upgraded from old versions may have it off."))
	}

	if isHttps {
		if !security.HttpStrictTransportSecurityEnabled {
			if !hstsHeaderSeen {
				findings = append(findings, newWebPortalFinding(checks.Info, "hsts-disabled", "",
					"The Strict-Transport-Security (HSTS) header is turned off, so browsers can be downgraded to HTTP. It is off by default."))
			}
		} else if security.HttpStrictTransportSecurityMaxAge < minimumHstsMaxAgeSeconds {
			findings = append(findings, newWebPortalFinding(checks.Info, "hsts-max-age-too-short", fmt.Sprint(security.HttpStrictTransportSecurityMaxAge),
				fmt.Sprintf("The HSTS max-age is %d seconds. Use at least %d seconds (six months); the default is one year.",
					security.HttpStrictTransportSecurityMaxAge, minimumHstsMaxAgeSeconds)))
		}
	}

	switch strings.ToLower(strings.TrimSpace(security.ReferrerPolicy)) {
	case "unsafe-url", "no-referrer-when-downgrade":
		findings = append(findings, newWebPortalFinding(checks.Info, "insecure-referrer-policy", strings.TrimSpace(security.ReferrerPolicy),
			"The Referrer-Policy is \""+strings.TrimSpace(security.ReferrerPolicy)+"\", which sends full Octopus URLs to other sites. The default is \"no-referrer\"."))
	}

	return findings
}
