package security

import (
	"errors"
	"fmt"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintTooManyAdministrators = "OctoLintTooManyAdministrators"

// administratorsTeamID is the ID of the built-in Octopus Administrators team, whose members can administer the whole
// server (see Team.OctopusAdministratorsTeamId and BuiltInTeamInitializer in the Octopus Server source).
const administratorsTeamID = "teams-administrators"

// administratorsTeam is the subset of a team that this check reads.
type administratorsTeam struct {
	MemberUserIds          []string `json:"MemberUserIds"`
	ExternalSecurityGroups []struct {
		Id          string `json:"Id"`
		DisplayName string `json:"DisplayName"`
	} `json:"ExternalSecurityGroups"`
}

// OctopusTooManyAdministratorsCheck reports when the Octopus Administrators team has more members than the
// maxAdministrators option allows. Members of the team have full control of the whole Octopus Server, so each
// additional administrator account is another way for an attacker to take control of everything it manages.
type OctopusTooManyAdministratorsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusTooManyAdministratorsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusTooManyAdministratorsCheck {
	return OctopusTooManyAdministratorsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusTooManyAdministratorsCheck) Id() string {
	return OctoLintTooManyAdministrators
}

func (o OctopusTooManyAdministratorsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	baseURL := o.client.HttpSession().BaseURL.String()

	team, err := newclient.Get[administratorsTeam](o.client.HttpSession(), baseURL+"/api/teams/"+administratorsTeamID)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	allUsers, err := newclient.Get[[]octopusUser](o.client.HttpSession(), baseURL+"/api/users/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	users := map[string]octopusUser{}
	for _, u := range *allUsers {
		users[u.Id] = u
	}

	findings := administratorFindings(*team, users)
	limit := o.config.MaxAdministrators

	if len(findings) > limit {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			fmt.Sprintf("The Octopus Administrators team has %s, more than the limit of %d. Administrators have full control "+
				"of the Octopus Server, so keep the team to the people who need it, and grant other users roles limited to what "+
				"they do. Members of other teams with the System administrator role are not counted", memberCount(len(findings)), limit),
			findings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		fmt.Sprintf("The Octopus Administrators team has %s, within the limit of %d", memberCount(len(findings)), limit),
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// memberCount describes a number of team members, e.g. "1 member" or "3 members".
func memberCount(count int) string {
	if count == 1 {
		return "1 member"
	}
	return fmt.Sprintf("%d members", count)
}

// administratorFindings returns a finding for each member of the Octopus Administrators team that counts towards the
// limit. Disabled users can't sign in, so they aren't counted. Each identity provider group counts as one member,
// because the users in it can't be listed through the Octopus API.
func administratorFindings(team administratorsTeam, users map[string]octopusUser) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	for _, id := range team.MemberUserIds {
		u, found := users[id]
		if found && !u.IsActive {
			continue
		}

		finding := checks.OctopusCheckFinding{
			SourceID:          id,
			SourceDescription: id,
			Type:              "system-administrator",
			Details:           "User",
		}
		if found {
			finding.SourceDescription = u.Username
			finding.Value = u.DisplayName
			if u.IsService {
				finding.Details = "Service account"
			}
		}
		findings = append(findings, finding)
	}

	for _, group := range team.ExternalSecurityGroups {
		name := group.DisplayName
		if name == "" {
			name = group.Id
		}
		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          group.Id,
			SourceDescription: name,
			Type:              "system-administrator-group",
			Details:           "Identity provider group. Its members can't be listed through the Octopus API, so it counts as one member",
		})
	}

	return findings
}
