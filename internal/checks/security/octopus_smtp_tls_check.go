package security

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintSmtpCredentialsWithoutTls = "OctoLintSmtpCredentialsWithoutTls"

const smtpUsernamePasswordCredentials = "UsernamePassword"

// smtpConfiguration is the subset of /api/smtpconfiguration that this check reads. The password is never returned,
// only whether one is set.
type smtpConfiguration struct {
	SmtpHost  string `json:"SmtpHost"`
	SmtpPort  *int   `json:"SmtpPort"`
	EnableSsl bool   `json:"EnableSsl"`
	Details   *struct {
		CredentialType string `json:"CredentialType"`
		SmtpLogin      string `json:"SmtpLogin"`
		SmtpPassword   *struct {
			HasValue bool `json:"HasValue"`
		} `json:"SmtpPassword"`
	} `json:"Details"`
}

// OctopusSmtpTlsCheck reports when the Octopus Server signs in to its SMTP server with a username and password without
// requiring TLS. With EnableSsl off, Octopus only uses STARTTLS when the server offers it, so anyone on the network
// path can remove the offer, and if the TLS handshake fails, Octopus retries without encryption (see
// SmtpClientWrapper in the Octopus Server source). Either way, the SMTP password and the email contents are sent in
// plain text.
type OctopusSmtpTlsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusSmtpTlsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusSmtpTlsCheck {
	return OctopusSmtpTlsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusSmtpTlsCheck) Id() string {
	return OctoLintSmtpCredentialsWithoutTls
}

func (o OctopusSmtpTlsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	smtp, err := newclient.Get[smtpConfiguration](o.client.HttpSession(), o.client.HttpSession().BaseURL.String()+"/api/smtpconfiguration")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if finding, ok := smtpTlsFinding(*smtp); ok {
		return checks.NewOctopusCheckResultWithFindings(
			"The Octopus Server signs in to its SMTP server with a username and password, but doesn't require TLS, so the "+
				"password and the emails can be sent in plain text. Turn on Use SSL/TLS in the SMTP settings, and use a port "+
				"that supports it",
			[]checks.OctopusCheckFinding{finding},
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"SMTP either requires TLS or doesn't sign in with a username and password",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// smtpTlsFinding returns a finding if SMTP is configured with username and password credentials and TLS isn't
// required. SMTP servers on the Octopus Server itself are skipped, because their traffic doesn't leave the machine.
func smtpTlsFinding(smtp smtpConfiguration) (checks.OctopusCheckFinding, bool) {
	host := strings.TrimSpace(smtp.SmtpHost)
	if host == "" || smtp.EnableSsl || smtp.Details == nil || isLoopbackHost(host) {
		return checks.OctopusCheckFinding{}, false
	}

	if !strings.EqualFold(smtp.Details.CredentialType, smtpUsernamePasswordCredentials) {
		return checks.OctopusCheckFinding{}, false
	}

	hasPassword := smtp.Details.SmtpPassword != nil && smtp.Details.SmtpPassword.HasValue
	if strings.TrimSpace(smtp.Details.SmtpLogin) == "" && !hasPassword {
		return checks.OctopusCheckFinding{}, false
	}

	server := host
	if smtp.SmtpPort != nil {
		server = net.JoinHostPort(host, strconv.Itoa(*smtp.SmtpPort))
	}

	return checks.OctopusCheckFinding{
		SourceID:          "smtp",
		SourceDescription: "SMTP settings",
		Type:              "smtp-credentials-without-tls",
		Value:             server,
		Details:           "Signs in with a username and password, and EnableSsl is turned off",
	}, true
}

// isLoopbackHost reports whether a host name refers to the local machine.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
