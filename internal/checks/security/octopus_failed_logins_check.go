package security

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintRepeatedFailedLogins = "OctoLintRepeatedFailedLogins"

// maxFailedLoginEvents caps how many failed sign-in events are read, so a server under constant attack can't make
// the check read its whole audit log.
const maxFailedLoginEvents = 10000

// maxListedValues caps how many IP addresses or usernames a finding lists.
const maxListedValues = 5

// failedLoginEvent is the subset of a LoginFailed audit event that this check reads. Octopus records the username that
// was tried, which for an API key is a masked form of the key, and the source IP address (see
// FailedAuthenticationAttemptTracker in the Octopus Server source).
type failedLoginEvent struct {
	Occurred  time.Time `json:"Occurred"`
	Username  string    `json:"Username"`
	IpAddress string    `json:"IpAddress"`
}

// OctopusFailedLoginsCheck reports usernames and IP addresses with many failed sign-ins in the audit log. Octopus only
// slows down or blocks repeated failures for a few minutes at a time, so slow password guessing doesn't stand out.
// Steady failures from one address usually mean a script or integration still using a revoked or leaked credential.
type OctopusFailedLoginsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusFailedLoginsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusFailedLoginsCheck {
	return OctopusFailedLoginsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusFailedLoginsCheck) Id() string {
	return OctoLintRepeatedFailedLogins
}

func (o OctopusFailedLoginsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	if o.config == nil {
		return nil, errors.New("config is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	days := max(o.config.FailedLoginsDays, 1)
	limit := max(o.config.MaxFailedLogins, 1)
	since := time.Now().AddDate(0, 0, -days)

	events, truncated, err := o.failedLogins(since)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := failedLoginFindings(events, limit)

	note := ""
	if truncated {
		note = fmt.Sprintf(". Only the latest %d failed sign-ins were read", maxFailedLoginEvents)
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			fmt.Sprintf("The following usernames and IP addresses had more than %d failed sign-ins in the last %d days. "+
				"Find out whether they are attacks or a script using an old credential, block addresses that shouldn't "+
				"reach Octopus, and update or revoke the credentials involved", limit, days)+note,
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		fmt.Sprintf("No usernames or IP addresses had more than %d failed sign-ins in the last %d days", limit, days)+note,
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// failedLogins returns the failed sign-ins since a time, newest first, up to maxFailedLoginEvents. The returned bool
// is true if there were more.
func (o OctopusFailedLoginsCheck) failedLogins(since time.Time) ([]failedLoginEvent, bool, error) {
	events := []failedLoginEvent{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[failedLoginEvent]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/events?eventCategories=LoginFailed"+
				"&from="+url.QueryEscape(since.Format(eventTimeFormat))+
				"&skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, false, err
		}

		events = append(events, page.Items...)

		if len(page.Items) < pageSize {
			return events, false, nil
		}

		if len(events) >= maxFailedLoginEvents {
			return events[:maxFailedLoginEvents], true, nil
		}
	}
}

// failedLoginGroup collects the failed sign-ins for one username or one IP address.
type failedLoginGroup struct {
	count  int
	first  time.Time
	last   time.Time
	others map[string]int
}

// failedLoginFindings returns a finding for each username, and each IP address, with more than limit failed sign-ins.
func failedLoginFindings(events []failedLoginEvent, limit int) []checks.OctopusCheckFinding {
	byUsername := map[string]*failedLoginGroup{}
	byIpAddress := map[string]*failedLoginGroup{}

	for _, event := range events {
		username := strings.TrimSpace(event.Username)
		if username == "" {
			username = "(unknown)"
		}
		ipAddress := strings.TrimSpace(event.IpAddress)
		if ipAddress == "" {
			ipAddress = "(unknown)"
		}

		addFailedLogin(byUsername, username, ipAddress, event.Occurred)
		addFailedLogin(byIpAddress, ipAddress, username, event.Occurred)
	}

	findings := []checks.OctopusCheckFinding{}

	for username, group := range byUsername {
		if group.count <= limit {
			continue
		}

		description := `Username "` + username + `"`
		if strings.HasPrefix(username, "API-") {
			description = "API key " + username
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          username,
			SourceDescription: description,
			Type:              "failed-logins-for-username",
			Value:             strconv.Itoa(group.count),
			Details:           failedLoginDetails(group, "from IP address", "from IP addresses"),
		})
	}

	for ipAddress, group := range byIpAddress {
		if group.count <= limit {
			continue
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          ipAddress,
			SourceDescription: "IP address " + ipAddress,
			Type:              "failed-logins-from-ip-address",
			Value:             strconv.Itoa(group.count),
			Details:           failedLoginDetails(group, "for username", "for usernames"),
		})
	}

	return findings
}

func addFailedLogin(groups map[string]*failedLoginGroup, key string, other string, occurred time.Time) {
	group, ok := groups[key]
	if !ok {
		group = &failedLoginGroup{first: occurred, last: occurred, others: map[string]int{}}
		groups[key] = group
	}

	group.count++
	group.others[other]++
	if occurred.Before(group.first) {
		group.first = occurred
	}
	if occurred.After(group.last) {
		group.last = occurred
	}
}

// failedLoginDetails describes when the failed sign-ins happened, and the IP addresses or usernames involved, most
// frequent first.
func failedLoginDetails(group *failedLoginGroup, singular string, plural string) string {
	others := make([]string, 0, len(group.others))
	for other := range group.others {
		others = append(others, other)
	}
	sort.Slice(others, func(i, j int) bool {
		if group.others[others[i]] != group.others[others[j]] {
			return group.others[others[i]] > group.others[others[j]]
		}
		return others[i] < others[j]
	})

	listed := []string{}
	for _, other := range others[:min(len(others), maxListedValues)] {
		listed = append(listed, fmt.Sprintf("%s (%d)", other, group.others[other]))
	}
	if len(others) > maxListedValues {
		listed = append(listed, fmt.Sprintf("and %d more", len(others)-maxListedValues))
	}

	label := plural
	if len(others) == 1 {
		label = singular
	}

	return fmt.Sprintf("%d failed sign-ins between %s and %s, %s %s",
		group.count,
		group.first.UTC().Format("2006-01-02 15:04"),
		group.last.UTC().Format("2006-01-02 15:04 UTC"),
		label,
		strings.Join(listed, ", "))
}
